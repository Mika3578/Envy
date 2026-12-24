//
// test_ed2k_secureident.cpp
//
// RSA SecureIdent sign/verify, malformed packets, and replay rejection.
// No live network. Hello advertisement stays 0.
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// SPDX-License-Identifier: AGPL-3.0-or-later
//

#include "../test_framework.h"
#include "../../Envy/Ed2kSecureIdent.h"
#include "../../Envy/SecureIdentPolicy.h"

#include <cstring>

static bool sign_and_verify(Ed2kSecureIdentKey& signer, Ed2kSecureIdentKey& verifier, DWORD challenge, BYTE kind, DWORD ip)
{
	BYTE message[128];
	size_t messageLen = 0;
	if (!Ed2kSecureIdentBuildSignedMessage(
	        verifier.publicKey, verifier.publicKeyLen, challenge, kind, ip, message, sizeof(message), messageLen))
		return false;
	BYTE signature[ED2K_SECUREIDENT_MAX_SIGNATURE];
	size_t signatureLen = sizeof(signature);
	if (!Ed2kSecureIdentSign(signer, message, messageLen, signature, signatureLen))
		return false;
	return Ed2kSecureIdentVerify(signer.publicKey, signer.publicKeyLen, message, messageLen, signature, signatureLen);
}

static bool test_secureident_v1_roundtrip()
{
	Ed2kSecureIdentKey signer;
	Ed2kSecureIdentKey verifier;
	Ed2kSecureIdentKeyInit(signer);
	Ed2kSecureIdentKeyInit(verifier);
	const bool ok = Ed2kSecureIdentGenerateKey(signer) && Ed2kSecureIdentGenerateKey(verifier) && sign_and_verify(signer, verifier, 0x11223344u, 0, 0);
	Ed2kSecureIdentKeyFree(signer);
	Ed2kSecureIdentKeyFree(verifier);
	return ok;
}

static bool test_secureident_v2_roundtrip()
{
	Ed2kSecureIdentKey signer;
	Ed2kSecureIdentKey verifier;
	Ed2kSecureIdentKeyInit(signer);
	Ed2kSecureIdentKeyInit(verifier);
	const bool ok = Ed2kSecureIdentGenerateKey(signer) && Ed2kSecureIdentGenerateKey(verifier) && sign_and_verify(signer, verifier, 7, ED2K_SECUREIDENT_CIP_LOCAL, 0x0100007Fu);
	Ed2kSecureIdentKeyFree(signer);
	Ed2kSecureIdentKeyFree(verifier);
	return ok;
}

static bool test_secureident_wrong_challenge_rejected()
{
	Ed2kSecureIdentKey signer;
	Ed2kSecureIdentKey verifier;
	Ed2kSecureIdentKeyInit(signer);
	Ed2kSecureIdentKeyInit(verifier);
	if (!Ed2kSecureIdentGenerateKey(signer) || !Ed2kSecureIdentGenerateKey(verifier))
		return false;
	BYTE message[128];
	size_t messageLen = 0;
	Ed2kSecureIdentBuildSignedMessage(verifier.publicKey, verifier.publicKeyLen, 11, 0, 0, message, sizeof(message), messageLen);
	BYTE signature[ED2K_SECUREIDENT_MAX_SIGNATURE];
	size_t signatureLen = sizeof(signature);
	if (!Ed2kSecureIdentSign(signer, message, messageLen, signature, signatureLen))
		return false;
	BYTE other[128];
	size_t otherLen = 0;
	Ed2kSecureIdentBuildSignedMessage(verifier.publicKey, verifier.publicKeyLen, 12, 0, 0, other, sizeof(other), otherLen);
	const bool rejected = !Ed2kSecureIdentVerify(signer.publicKey, signer.publicKeyLen, other, otherLen, signature, signatureLen);
	Ed2kSecureIdentKeyFree(signer);
	Ed2kSecureIdentKeyFree(verifier);
	return rejected;
}

static bool test_secureident_wrong_key_rejected()
{
	Ed2kSecureIdentKey signer;
	Ed2kSecureIdentKey verifier;
	Ed2kSecureIdentKey other;
	Ed2kSecureIdentKeyInit(signer);
	Ed2kSecureIdentKeyInit(verifier);
	Ed2kSecureIdentKeyInit(other);
	if (!Ed2kSecureIdentGenerateKey(signer) || !Ed2kSecureIdentGenerateKey(verifier) || !Ed2kSecureIdentGenerateKey(other))
		return false;
	BYTE message[128];
	size_t messageLen = 0;
	Ed2kSecureIdentBuildSignedMessage(verifier.publicKey, verifier.publicKeyLen, 21, 0, 0, message, sizeof(message), messageLen);
	BYTE signature[ED2K_SECUREIDENT_MAX_SIGNATURE];
	size_t signatureLen = sizeof(signature);
	if (!Ed2kSecureIdentSign(signer, message, messageLen, signature, signatureLen))
		return false;
	const bool rejected = !Ed2kSecureIdentVerify(other.publicKey, other.publicKeyLen, message, messageLen, signature, signatureLen);
	Ed2kSecureIdentKeyFree(signer);
	Ed2kSecureIdentKeyFree(verifier);
	Ed2kSecureIdentKeyFree(other);
	return rejected;
}

static bool test_secureident_zero_challenge_rejected()
{
	Ed2kSecureIdentKey key;
	Ed2kSecureIdentKeyInit(key);
	if (!Ed2kSecureIdentGenerateKey(key))
		return false;
	BYTE message[128];
	size_t messageLen = 0;
	const bool rejected = !Ed2kSecureIdentBuildSignedMessage(key.publicKey, key.publicKeyLen, 0, 0, 0, message, sizeof(message), messageLen);
	Ed2kSecureIdentKeyFree(key);
	return rejected;
}

static bool test_secureident_truncated_key_rejected()
{
	Ed2kSecureIdentKey key;
	Ed2kSecureIdentKeyInit(key);
	if (!Ed2kSecureIdentGenerateKey(key) || key.publicKeyLen < 2)
		return false;
	const bool rejected = !Ed2kSecureIdentParsePublicKey(key.publicKey, key.publicKeyLen - 1);
	Ed2kSecureIdentKeyFree(key);
	return rejected;
}

static bool test_secureident_state_packet_bounds()
{
	BYTE good[5] = { 2, 1, 0, 0, 0 };
	BYTE state = 0;
	DWORD challenge = 0;
	if (!Ed2kSecureIdentParseState(good, 5, state, challenge) || state != 2 || challenge != 1)
		return false;
	BYTE zero[5] = { 1, 0, 0, 0, 0 };
	BYTE badState[5] = { 3, 1, 0, 0, 0 };
	return !Ed2kSecureIdentParseState(good, 4, state, challenge) && !Ed2kSecureIdentParseState(zero, 5, state, challenge) && !Ed2kSecureIdentParseState(badState, 5, state, challenge);
}

static bool test_secureident_signature_replay_shape()
{
	BYTE v1[12];
	memset(v1, 0x5A, sizeof(v1));
	v1[0] = 11;
	const BYTE* signature = nullptr;
	BYTE signatureLen = 0;
	BYTE kind = 9;
	if (Ed2kSecureIdentParseSignaturePacket(v1, 12, false, signature, signatureLen, kind))
		return false;
	BYTE v2[13];
	memset(v2, 0x5A, sizeof(v2));
	v2[0] = 11;
	v2[12] = ED2K_SECUREIDENT_CIP_REMOTE;
	if (Ed2kSecureIdentParseSignaturePacket(v2, 13, true, signature, signatureLen, kind))
		return false;
	v2[12] = 1;
	return !Ed2kSecureIdentParseSignaturePacket(v2, 13, true, signature, signatureLen, kind) && !Ed2kSecureIdentParseSignaturePacket(v1, 12, false, signature, signatureLen, kind) && Ed2kSecureIdentAdvertisedVersion() == 0 && !Ed2kSecureIdentUseV2(3, true) && Ed2kSecureIdentUseV2(2, true) && !Ed2kSecureIdentUseV2(2, false);
}

static bool test_secureident_valid_signature_packet()
{
	BYTE v1[49];
	memset(v1, 0x5A, sizeof(v1));
	v1[0] = 48;
	const BYTE* signature = nullptr;
	BYTE signatureLen = 0;
	BYTE kind = 9;
	if (!Ed2kSecureIdentParseSignaturePacket(v1, 49, false, signature, signatureLen, kind) || signatureLen != 48 || kind != 0)
		return false;
	BYTE v2[50];
	memset(v2, 0x5A, sizeof(v2));
	v2[0] = 48;
	v2[49] = ED2K_SECUREIDENT_CIP_REMOTE;
	return Ed2kSecureIdentParseSignaturePacket(v2, 50, true, signature, signatureLen, kind) && kind == ED2K_SECUREIDENT_CIP_REMOTE;
}

static bool test_secureident_private_roundtrip()
{
	Ed2kSecureIdentKey key;
	Ed2kSecureIdentKey loaded;
	Ed2kSecureIdentKeyInit(key);
	Ed2kSecureIdentKeyInit(loaded);
	if (!Ed2kSecureIdentGenerateKey(key))
		return false;
	BYTE blob[1024];
	DWORD blobLen = sizeof(blob);
	if (!Ed2kSecureIdentExportPrivate(key, blob, blobLen) || !Ed2kSecureIdentImportPrivate(loaded, blob, blobLen))
		return false;
	const bool same = loaded.publicKeyLen == key.publicKeyLen && memcmp(loaded.publicKey, key.publicKey, key.publicKeyLen) == 0 && sign_and_verify(loaded, key, 99, 0, 0);
	Ed2kSecureIdentKeyFree(key);
	Ed2kSecureIdentKeyFree(loaded);
	return same;
}

void register_ed2k_secureident_tests(TestSuite& suite)
{
	suite.add_test("secureident_v1_roundtrip", test_secureident_v1_roundtrip);
	suite.add_test("secureident_v2_roundtrip", test_secureident_v2_roundtrip);
	suite.add_test("secureident_wrong_challenge_rejected", test_secureident_wrong_challenge_rejected);
	suite.add_test("secureident_wrong_key_rejected", test_secureident_wrong_key_rejected);
	suite.add_test("secureident_zero_challenge_rejected", test_secureident_zero_challenge_rejected);
	suite.add_test("secureident_truncated_key_rejected", test_secureident_truncated_key_rejected);
	suite.add_test("secureident_state_packet_bounds", test_secureident_state_packet_bounds);
	suite.add_test("secureident_signature_packet_shape", test_secureident_signature_replay_shape);
	suite.add_test("secureident_valid_signature_packet", test_secureident_valid_signature_packet);
	suite.add_test("secureident_private_roundtrip", test_secureident_private_roundtrip);
}

ENVY_REGISTER_TEST_MODULE(register_ed2k_secureident_tests);
