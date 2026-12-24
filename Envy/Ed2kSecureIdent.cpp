//
// Ed2kSecureIdent.cpp
//
// RSA-384 SecureIdent via CryptoAPI. Windows CNG rejects 384-bit RSA keys
// (minimum 512), and SecureIdent requires a 384-bit modulus. Signatures are
// reversed to the big-endian form used by eMule and aMule.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "Ed2kSecureIdent.h"

#include <wincrypt.h>

#include <cstring>
#include <vector>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")

namespace
{
// rsaEncryption OID plus NULL parameters. The SEQUENCE header is added by the encoder.
const BYTE kRsaOid[] = { 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00 };
const DWORD kRsaSignFlags = (ED2K_SECUREIDENT_RSA_BITS << 16) | CRYPT_EXPORTABLE;

void WriteU32LE(BYTE* out, DWORD value)
{
	out[0] = static_cast<BYTE>(value);
	out[1] = static_cast<BYTE>(value >> 8);
	out[2] = static_cast<BYTE>(value >> 16);
	out[3] = static_cast<BYTE>(value >> 24);
}

DWORD ReadU32LE(const BYTE* in)
{
	return static_cast<DWORD>(in[0]) | (static_cast<DWORD>(in[1]) << 8) | (static_cast<DWORD>(in[2]) << 16) | (static_cast<DWORD>(in[3]) << 24);
}

void ReverseBytes(BYTE* data, size_t len)
{
	for (size_t i = 0; i < len / 2; ++i)
	{
		const BYTE tmp = data[i];
		data[i] = data[len - 1 - i];
		data[len - 1 - i] = tmp;
	}
}

bool DerReadLen(const BYTE* data, size_t len, size_t& pos, size_t& outLen)
{
	if (pos >= len)
		return false;
	const BYTE first = data[pos++];
	if ((first & 0x80) == 0)
	{
		outLen = first;
		return pos + outLen <= len;
	}
	const size_t count = static_cast<size_t>(first & 0x7F);
	if (count == 0 || count > 2 || pos + count > len)
		return false;
	outLen = 0;
	for (size_t i = 0; i < count; ++i)
		outLen = (outLen << 8) | data[pos++];
	return outLen >= 0x80 && pos + outLen <= len;
}

bool DerRead(const BYTE* data, size_t len, size_t& pos, BYTE tag, const BYTE*& body, size_t& bodyLen)
{
	if (pos >= len)
		return false;
	if (data[pos] != tag)
		return false;
	++pos;
	if (!DerReadLen(data, len, pos, bodyLen))
		return false;
	body = data + pos;
	pos += bodyLen;
	return true;
}

void DerPutLen(std::vector<BYTE>& out, size_t len)
{
	if (len < 0x80)
	{
		out.push_back(static_cast<BYTE>(len));
		return;
	}
	if (len <= 0xFF)
	{
		out.push_back(0x81);
		out.push_back(static_cast<BYTE>(len));
		return;
	}
	out.push_back(0x82);
	out.push_back(static_cast<BYTE>(len >> 8));
	out.push_back(static_cast<BYTE>(len));
}

void DerPutInteger(std::vector<BYTE>& out, const BYTE* value, size_t len)
{
	while (len > 1 && value[0] == 0)
	{
		++value;
		--len;
	}
	const bool pad = (value[0] & 0x80) != 0;
	out.push_back(0x02);
	DerPutLen(out, len + (pad ? 1u : 0u));
	if (pad)
		out.push_back(0);
	out.insert(out.end(), value, value + len);
}

bool EncodeSpki(const BYTE* modulus, size_t modulusLen, const BYTE* exponent, size_t exponentLen, BYTE* out, BYTE& outLen)
{
	std::vector<BYTE> rsa;
	std::vector<BYTE> ints;
	DerPutInteger(ints, modulus, modulusLen);
	DerPutInteger(ints, exponent, exponentLen);
	rsa.push_back(0x30);
	DerPutLen(rsa, ints.size());
	rsa.insert(rsa.end(), ints.begin(), ints.end());

	std::vector<BYTE> bitString;
	bitString.push_back(0x03);
	DerPutLen(bitString, rsa.size() + 1);
	bitString.push_back(0x00);
	bitString.insert(bitString.end(), rsa.begin(), rsa.end());

	std::vector<BYTE> body;
	body.push_back(0x30);
	DerPutLen(body, sizeof(kRsaOid));
	body.insert(body.end(), kRsaOid, kRsaOid + sizeof(kRsaOid));
	body.insert(body.end(), bitString.begin(), bitString.end());

	std::vector<BYTE> spki;
	spki.push_back(0x30);
	DerPutLen(spki, body.size());
	spki.insert(spki.end(), body.begin(), body.end());
	if (spki.empty() || spki.size() > ED2K_SECUREIDENT_MAX_PUBLIC_KEY)
		return false;
	memcpy(out, spki.data(), spki.size());
	outLen = static_cast<BYTE>(spki.size());
	return true;
}

bool DecodeSpki(const BYTE* der, size_t derLen, std::vector<BYTE>& modulus, std::vector<BYTE>& exponent)
{
	size_t pos = 0;
	const BYTE* body = nullptr;
	size_t bodyLen = 0;
	if (!DerRead(der, derLen, pos, 0x30, body, bodyLen) || pos != derLen)
		return false;

	size_t inner = 0;
	const BYTE* alg = nullptr;
	size_t algLen = 0;
	if (!DerRead(body, bodyLen, inner, 0x30, alg, algLen))
		return false;
	if (algLen != sizeof(kRsaOid) || memcmp(alg, kRsaOid, sizeof(kRsaOid)) != 0)
		return false;

	const BYTE* bits = nullptr;
	size_t bitsLen = 0;
	if (!DerRead(body, bodyLen, inner, 0x03, bits, bitsLen) || inner != bodyLen)
		return false;
	if (bitsLen < 2 || bits[0] != 0)
		return false;

	size_t rsaPos = 0;
	const BYTE* rsa = nullptr;
	size_t rsaLen = 0;
	if (!DerRead(bits + 1, bitsLen - 1, rsaPos, 0x30, rsa, rsaLen) || rsaPos != bitsLen - 1)
		return false;

	size_t intPos = 0;
	const BYTE* mod = nullptr;
	size_t modLen = 0;
	const BYTE* exp = nullptr;
	size_t expLen = 0;
	if (!DerRead(rsa, rsaLen, intPos, 0x02, mod, modLen))
		return false;
	if (!DerRead(rsa, rsaLen, intPos, 0x02, exp, expLen) || intPos != rsaLen)
		return false;
	if (modLen == 0 || expLen == 0 || expLen > 4)
		return false;
	if (mod[0] == 0)
	{
		++mod;
		--modLen;
	}
	if (exp[0] == 0)
	{
		++exp;
		--expLen;
	}
	if (modLen != ED2K_SECUREIDENT_RSA_BITS / 8 || expLen == 0)
		return false;
	modulus.assign(mod, mod + modLen);
	exponent.assign(exp, exp + expLen);
	return true;
}

bool AcquireProvider(HCRYPTPROV& prov)
{
	prov = 0;
	if (CryptAcquireContextW(&prov, nullptr, nullptr, PROV_RSA_AES, CRYPT_VERIFYCONTEXT))
		return true;
	return CryptAcquireContextW(&prov, nullptr, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) != FALSE;
}

bool ExportPublicSpki(HCRYPTKEY key, BYTE* out, BYTE& outLen)
{
	DWORD blobLen = 0;
	if (!CryptExportKey(key, 0, PUBLICKEYBLOB, 0, nullptr, &blobLen) || blobLen < sizeof(BLOBHEADER) + sizeof(RSAPUBKEY))
		return false;
	std::vector<BYTE> blob(blobLen);
	if (!CryptExportKey(key, 0, PUBLICKEYBLOB, 0, blob.data(), &blobLen))
		return false;
	const auto* header = reinterpret_cast<const BLOBHEADER*>(blob.data());
	const auto* rsa = reinterpret_cast<const RSAPUBKEY*>(blob.data() + sizeof(BLOBHEADER));
	if (header->bType != PUBLICKEYBLOB || rsa->magic != 0x31415352 || rsa->bitlen != ED2K_SECUREIDENT_RSA_BITS)
		return false;
	const size_t modulusLen = rsa->bitlen / 8;
	if (sizeof(BLOBHEADER) + sizeof(RSAPUBKEY) + modulusLen > blobLen)
		return false;
	BYTE modulus[ED2K_SECUREIDENT_RSA_BITS / 8];
	memcpy(modulus, blob.data() + sizeof(BLOBHEADER) + sizeof(RSAPUBKEY), modulusLen);
	ReverseBytes(modulus, modulusLen);
	BYTE exponent[4] = {
		static_cast<BYTE>(rsa->pubexp >> 24),
		static_cast<BYTE>(rsa->pubexp >> 16),
		static_cast<BYTE>(rsa->pubexp >> 8),
		static_cast<BYTE>(rsa->pubexp)
	};
	size_t exponentLen = 4;
	while (exponentLen > 1 && exponent[4 - exponentLen] == 0)
		--exponentLen;
	return EncodeSpki(modulus, modulusLen, exponent + (4 - exponentLen), exponentLen, out, outLen);
}

bool ImportPublic(HCRYPTPROV prov, const BYTE* der, size_t derLen, HCRYPTKEY& key)
{
	std::vector<BYTE> modulus;
	std::vector<BYTE> exponent;
	if (!DecodeSpki(der, derLen, modulus, exponent))
		return false;

	DWORD pubexp = 0;
	for (BYTE b : exponent)
		pubexp = (pubexp << 8) | b;
	if (pubexp < 3)
		return false;

	const size_t modulusLen = modulus.size();
	std::vector<BYTE> blob(sizeof(BLOBHEADER) + sizeof(RSAPUBKEY) + modulusLen);
	auto* header = reinterpret_cast<BLOBHEADER*>(blob.data());
	header->bType = PUBLICKEYBLOB;
	header->bVersion = CUR_BLOB_VERSION;
	header->reserved = 0;
	header->aiKeyAlg = CALG_RSA_SIGN;
	auto* rsa = reinterpret_cast<RSAPUBKEY*>(blob.data() + sizeof(BLOBHEADER));
	rsa->magic = 0x31415352;
	rsa->bitlen = ED2K_SECUREIDENT_RSA_BITS;
	rsa->pubexp = pubexp;
	BYTE* mod = blob.data() + sizeof(BLOBHEADER) + sizeof(RSAPUBKEY);
	memcpy(mod, modulus.data(), modulusLen);
	ReverseBytes(mod, modulusLen);
	return CryptImportKey(prov, blob.data(), static_cast<DWORD>(blob.size()), 0, 0, &key) != FALSE;
}

bool HashSha1(HCRYPTPROV prov, const BYTE* message, size_t messageLen, HCRYPTHASH& hash)
{
	hash = 0;
	if (!CryptCreateHash(prov, CALG_SHA1, 0, 0, &hash))
		return false;
	if (!CryptHashData(hash, message, static_cast<DWORD>(messageLen), 0))
	{
		CryptDestroyHash(hash);
		hash = 0;
		return false;
	}
	return true;
}

Ed2kSecureIdentKey g_localKey;
bool g_localReady = false;
}

void Ed2kSecureIdentKeyInit(Ed2kSecureIdentKey& key)
{
	key.hProv = nullptr;
	key.hKey = nullptr;
	key.publicKeyLen = 0;
	memset(key.publicKey, 0, sizeof(key.publicKey));
}

void Ed2kSecureIdentKeyFree(Ed2kSecureIdentKey& key)
{
	if (key.hKey)
		CryptDestroyKey(static_cast<HCRYPTKEY>(reinterpret_cast<uintptr_t>(key.hKey)));
	if (key.hProv)
		CryptReleaseContext(static_cast<HCRYPTPROV>(reinterpret_cast<uintptr_t>(key.hProv)), 0);
	Ed2kSecureIdentKeyInit(key);
}

bool Ed2kSecureIdentGenerateKey(Ed2kSecureIdentKey& key)
{
	Ed2kSecureIdentKeyFree(key);
	HCRYPTPROV prov = 0;
	HCRYPTKEY handle = 0;
	if (!AcquireProvider(prov))
		return false;
	if (!CryptGenKey(prov, CALG_RSA_SIGN, kRsaSignFlags, &handle))
	{
		CryptReleaseContext(prov, 0);
		return false;
	}
	if (!ExportPublicSpki(handle, key.publicKey, key.publicKeyLen))
	{
		CryptDestroyKey(handle);
		CryptReleaseContext(prov, 0);
		return false;
	}
	key.hProv = reinterpret_cast<void*>(prov);
	key.hKey = reinterpret_cast<void*>(handle);
	return true;
}

bool Ed2kSecureIdentExportPrivate(const Ed2kSecureIdentKey& key, BYTE* out, DWORD& outLen)
{
	if (!key.hKey || !out)
		return false;
	return CryptExportKey(static_cast<HCRYPTKEY>(reinterpret_cast<uintptr_t>(key.hKey)), 0, PRIVATEKEYBLOB, 0, out, &outLen) != FALSE;
}

bool Ed2kSecureIdentImportPrivate(Ed2kSecureIdentKey& key, const BYTE* blob, DWORD blobLen)
{
	Ed2kSecureIdentKeyFree(key);
	if (!blob || blobLen < sizeof(BLOBHEADER) + sizeof(RSAPUBKEY))
		return false;
	HCRYPTPROV prov = 0;
	HCRYPTKEY handle = 0;
	if (!AcquireProvider(prov))
		return false;
	if (!CryptImportKey(prov, blob, blobLen, 0, CRYPT_EXPORTABLE, &handle))
	{
		CryptReleaseContext(prov, 0);
		return false;
	}
	if (!ExportPublicSpki(handle, key.publicKey, key.publicKeyLen))
	{
		CryptDestroyKey(handle);
		CryptReleaseContext(prov, 0);
		return false;
	}
	key.hProv = reinterpret_cast<void*>(prov);
	key.hKey = reinterpret_cast<void*>(handle);
	return true;
}

bool Ed2kSecureIdentParsePublicKey(const BYTE* der, size_t derLen)
{
	std::vector<BYTE> modulus;
	std::vector<BYTE> exponent;
	return der && DecodeSpki(der, derLen, modulus, exponent);
}

bool Ed2kSecureIdentBuildSignedMessage(
    const BYTE* verifierPublicKey,
    size_t verifierPublicKeyLen,
    DWORD challenge,
    BYTE v2Kind,
    DWORD challengeIpNetworkOrder,
    BYTE* out,
    size_t outMax,
    size_t& outLen)
{
	outLen = 0;
	if (!verifierPublicKey || !out || challenge == 0 || !Ed2kSecureIdentParsePublicKey(verifierPublicKey, verifierPublicKeyLen))
		return false;
	const size_t need = verifierPublicKeyLen + 4 + (v2Kind ? 5u : 0u);
	if (need > outMax)
		return false;
	if (v2Kind != 0 && v2Kind != ED2K_SECUREIDENT_CIP_REMOTE && v2Kind != ED2K_SECUREIDENT_CIP_LOCAL)
		return false;
	memcpy(out, verifierPublicKey, verifierPublicKeyLen);
	WriteU32LE(out + verifierPublicKeyLen, challenge);
	if (v2Kind)
	{
		WriteU32LE(out + verifierPublicKeyLen + 4, challengeIpNetworkOrder);
		out[verifierPublicKeyLen + 8] = v2Kind;
	}
	outLen = need;
	return true;
}

bool Ed2kSecureIdentSign(
    const Ed2kSecureIdentKey& key,
    const BYTE* message,
    size_t messageLen,
    BYTE* signature,
    size_t& signatureLen)
{
	if (!key.hProv || !key.hKey || !message || !signature || messageLen == 0)
		return false;
	if (signatureLen < ED2K_SECUREIDENT_SIGNATURE_BYTES)
		return false;
	HCRYPTHASH hash = 0;
	if (!HashSha1(static_cast<HCRYPTPROV>(reinterpret_cast<uintptr_t>(key.hProv)), message, messageLen, hash))
		return false;
	DWORD written = static_cast<DWORD>(signatureLen);
	const BOOL ok = CryptSignHash(hash, AT_SIGNATURE, nullptr, 0, signature, &written);
	CryptDestroyHash(hash);
	if (!ok || written != ED2K_SECUREIDENT_SIGNATURE_BYTES)
		return false;
	ReverseBytes(signature, written);
	signatureLen = written;
	return true;
}

bool Ed2kSecureIdentVerify(
    const BYTE* signerPublicKey,
    size_t signerPublicKeyLen,
    const BYTE* message,
    size_t messageLen,
    const BYTE* signature,
    size_t signatureLen)
{
	if (!signerPublicKey || !message || !signature || signatureLen != ED2K_SECUREIDENT_SIGNATURE_BYTES)
		return false;
	HCRYPTPROV prov = 0;
	HCRYPTKEY key = 0;
	if (!AcquireProvider(prov))
		return false;
	bool ok = false;
	if (ImportPublic(prov, signerPublicKey, signerPublicKeyLen, key))
	{
		BYTE native[ED2K_SECUREIDENT_SIGNATURE_BYTES];
		memcpy(native, signature, sizeof(native));
		ReverseBytes(native, sizeof(native));
		HCRYPTHASH hash = 0;
		if (HashSha1(prov, message, messageLen, hash))
		{
			ok = CryptVerifySignature(hash, native, static_cast<DWORD>(sizeof(native)), key, nullptr, 0) != FALSE;
			CryptDestroyHash(hash);
		}
		CryptDestroyKey(key);
	}
	CryptReleaseContext(prov, 0);
	return ok;
}

bool Ed2kSecureIdentParseState(const BYTE* payload, size_t len, BYTE& state, DWORD& challenge)
{
	if (!payload || len != 5)
		return false;
	state = payload[0];
	challenge = ReadU32LE(payload + 1);
	return state <= ED2K_SECUREIDENT_STATE_KEY_AND_SIGNATURE_NEEDED && challenge != 0;
}

bool Ed2kSecureIdentParsePublicKeyPacket(const BYTE* payload, size_t len, const BYTE*& key, BYTE& keyLen)
{
	key = nullptr;
	keyLen = 0;
	if (!payload || len < 10 || len > 250 || payload[0] != len - 1)
		return false;
	if (!Ed2kSecureIdentParsePublicKey(payload + 1, payload[0]))
		return false;
	key = payload + 1;
	keyLen = payload[0];
	return true;
}

bool Ed2kSecureIdentParseSignaturePacket(
    const BYTE* payload,
    size_t len,
    bool peerSupportsV2,
    const BYTE*& signature,
    BYTE& signatureLen,
    BYTE& v2Kind)
{
	signature = nullptr;
	signatureLen = 0;
	v2Kind = 0;
	if (!payload || len < 10 || len > 250)
		return false;
	if (payload[0] == len - 1)
	{
		if (payload[0] != ED2K_SECUREIDENT_SIGNATURE_BYTES)
			return false;
		signature = payload + 1;
		signatureLen = payload[0];
		return true;
	}
	if (peerSupportsV2 && payload[0] == len - 2)
	{
		v2Kind = payload[len - 1];
		if (v2Kind != ED2K_SECUREIDENT_CIP_REMOTE && v2Kind != ED2K_SECUREIDENT_CIP_LOCAL)
			return false;
		if (payload[0] != ED2K_SECUREIDENT_SIGNATURE_BYTES)
			return false;
		signature = payload + 1;
		signatureLen = payload[0];
		return true;
	}
	return false;
}

bool Ed2kSecureIdentUseV2(BYTE peerSecureIdentNibble, bool peerHasIPv4)
{
	if ((peerSecureIdentNibble & 1) != 0 || peerSecureIdentNibble == 0)
		return false;
	return peerHasIPv4 && (peerSecureIdentNibble & 2) != 0;
}

bool Ed2kSecureIdentEnsureLocalKey(const wchar_t* dataPath)
{
	if (g_localReady)
		return true;
	if (!dataPath || !dataPath[0])
		return false;

	wchar_t path[MAX_PATH];
	size_t pathLen = 0;
	while (pathLen < MAX_PATH && dataPath[pathLen] != L'\0')
		++pathLen;
	if (pathLen >= MAX_PATH || pathLen + 20 >= MAX_PATH)
		return false;
	wcscpy_s(path, dataPath);
	wcscat_s(path, L"secureident.key");

	Ed2kSecureIdentKeyInit(g_localKey);
	HANDLE file = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
	if (file != INVALID_HANDLE_VALUE)
	{
		const DWORD size = GetFileSize(file, nullptr);
		bool loaded = false;
		if (size > 0 && size < 64 * 1024)
		{
			std::vector<BYTE> stored(size);
			DWORD read = 0;
			if (ReadFile(file, stored.data(), size, &read, nullptr) && read == size)
			{
				DATA_BLOB in = { size, stored.data() };
				DATA_BLOB plain = {};
				if (CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, 0, &plain))
				{
					loaded = Ed2kSecureIdentImportPrivate(g_localKey, plain.pbData, plain.cbData);
					SecureZeroMemory(plain.pbData, plain.cbData);
					LocalFree(plain.pbData);
				}
			}
		}
		CloseHandle(file);
		g_localReady = loaded;
		return loaded;
	}

	if (!Ed2kSecureIdentGenerateKey(g_localKey))
		return false;

	BYTE privateBlob[1024];
	DWORD privateLen = sizeof(privateBlob);
	if (!Ed2kSecureIdentExportPrivate(g_localKey, privateBlob, privateLen))
	{
		Ed2kSecureIdentKeyFree(g_localKey);
		return false;
	}
	DATA_BLOB plain = { privateLen, privateBlob };
	DATA_BLOB prot = {};
	const bool sealed = CryptProtectData(&plain, L"Envy SecureIdent", nullptr, nullptr, nullptr, 0, &prot) != FALSE;
	SecureZeroMemory(privateBlob, sizeof(privateBlob));
	if (!sealed)
	{
		Ed2kSecureIdentKeyFree(g_localKey);
		return false;
	}

	file = CreateFileW(path, GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
	bool wrote = false;
	if (file != INVALID_HANDLE_VALUE)
	{
		DWORD written = 0;
		wrote = WriteFile(file, prot.pbData, prot.cbData, &written, nullptr) && written == prot.cbData;
		CloseHandle(file);
		if (!wrote)
			DeleteFileW(path);
	}
	LocalFree(prot.pbData);
	g_localReady = wrote;
	if (!wrote)
		Ed2kSecureIdentKeyFree(g_localKey);
	return wrote;
}

const Ed2kSecureIdentKey* Ed2kSecureIdentLocalKey()
{
	return g_localReady ? &g_localKey : nullptr;
}
