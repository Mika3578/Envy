//
// Ed2kSecureIdent.h
//
// eMule-compatible ED2K SecureIdent helpers. RSA-384, SHA-1, PKCS#1 v1.5.
// Public keys on the wire are SubjectPublicKeyInfo DER. Signatures are
// big-endian, matching Crypto++ / eMule.
// Hello advertisement stays 0 until live interop (#539, #160).
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#pragma once

#include <windows.h>
#include <cstddef>
#include <cstdint>

constexpr BYTE ED2K_SECUREIDENT_STATE_UNAVAILABLE = 0;
constexpr BYTE ED2K_SECUREIDENT_STATE_SIGNATURE_NEEDED = 1;
constexpr BYTE ED2K_SECUREIDENT_STATE_KEY_AND_SIGNATURE_NEEDED = 2;

constexpr BYTE ED2K_SECUREIDENT_CIP_REMOTE = 10;
constexpr BYTE ED2K_SECUREIDENT_CIP_LOCAL = 20;

constexpr size_t ED2K_SECUREIDENT_MAX_PUBLIC_KEY = 80;
constexpr size_t ED2K_SECUREIDENT_MAX_SIGNATURE = 250;
constexpr size_t ED2K_SECUREIDENT_SIGNATURE_BYTES = 48;
constexpr unsigned ED2K_SECUREIDENT_RSA_BITS = 384;

struct Ed2kSecureIdentKey
{
	void* hProv;
	void* hKey;
	BYTE publicKey[ED2K_SECUREIDENT_MAX_PUBLIC_KEY];
	BYTE publicKeyLen;
};

void Ed2kSecureIdentKeyInit(Ed2kSecureIdentKey& key);
void Ed2kSecureIdentKeyFree(Ed2kSecureIdentKey& key);
bool Ed2kSecureIdentGenerateKey(Ed2kSecureIdentKey& key);
bool Ed2kSecureIdentExportPrivate(const Ed2kSecureIdentKey& key, BYTE* out, DWORD& outLen);
bool Ed2kSecureIdentImportPrivate(Ed2kSecureIdentKey& key, const BYTE* blob, DWORD blobLen);

bool Ed2kSecureIdentParsePublicKey(const BYTE* der, size_t derLen);
bool Ed2kSecureIdentBuildSignedMessage(
    const BYTE* verifierPublicKey,
    size_t verifierPublicKeyLen,
    DWORD challenge,
    BYTE v2Kind,
    DWORD challengeIpNetworkOrder,
    BYTE* out,
    size_t outMax,
    size_t& outLen);

bool Ed2kSecureIdentSign(
    const Ed2kSecureIdentKey& key,
    const BYTE* message,
    size_t messageLen,
    BYTE* signature,
    size_t& signatureLen);

bool Ed2kSecureIdentVerify(
    const BYTE* signerPublicKey,
    size_t signerPublicKeyLen,
    const BYTE* message,
    size_t messageLen,
    const BYTE* signature,
    size_t signatureLen);

bool Ed2kSecureIdentParseState(const BYTE* payload, size_t len, BYTE& state, DWORD& challenge);
bool Ed2kSecureIdentParsePublicKeyPacket(const BYTE* payload, size_t len, const BYTE*& key, BYTE& keyLen);
bool Ed2kSecureIdentParseSignaturePacket(
    const BYTE* payload,
    size_t len,
    bool peerSupportsV2,
    const BYTE*& signature,
    BYTE& signatureLen,
    BYTE& v2Kind);

// aMule prefers v1 when the peer advertises it. v2 only for a v2-only peer with IPv4.
// A peer nibble of 0 still gets a v1 answer to an unsolicited challenge.
bool Ed2kSecureIdentUseV2(BYTE peerSecureIdentNibble, bool peerHasIPv4);

// Process-wide local identity. Tests may generate an in-memory key instead.
bool Ed2kSecureIdentEnsureLocalKey(const wchar_t* dataPath);
const Ed2kSecureIdentKey* Ed2kSecureIdentLocalKey();
