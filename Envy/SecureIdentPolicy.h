//
// SecureIdentPolicy.h
//
// Pure ED2K/eMule SecureIdent policy helpers (no network / MFC).
// Shared by CEDClient and EnvyTests smoke tests.
//
// RSA SecureIdent handlers exist (#539). Hello advertisement stays 0 until
// live Envy ↔ eMule/aMule interop (#160). Legacy MD5/non-zero payloads are
// never accepted as proof of identity (#75).
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#pragma once

#include <windows.h>

// Local SecureIdent session states used by CEDClient.
enum
{
	ED2K_SECUREIDENT_STATE_NONE = 0,
	ED2K_SECUREIDENT_STATE_CHALLENGING = 1,
	ED2K_SECUREIDENT_STATE_RESPONDING = 2,
	ED2K_SECUREIDENT_STATE_VERIFIED = 3
};

// Hello FeatureVersions SecureIdent nibble. Stay 0 until live interop.
inline BYTE Ed2kSecureIdentAdvertisedVersion()
{
	return 0;
}

// RSA sign/verify is implemented. Advertisement remains separate.
inline BOOL Ed2kSecureIdentIsImplemented()
{
	return TRUE;
}

// Reject every non-RSA SecureIdent payload. Length, null, zero-fill,
// non-zero bytes, and legacy MD5-shaped payloads are refused.
inline BOOL Ed2kSecureIdentAcceptResponse(const BYTE* pResponse, DWORD nLength)
{
	(void)pResponse;
	(void)nLength;
	return FALSE;
}

// Verified only after the RSA signature path sets STATE_VERIFIED.
inline BOOL Ed2kSecureIdentIsVerifiedState(DWORD nState)
{
	return Ed2kSecureIdentIsImplemented()
		&& nState == ED2K_SECUREIDENT_STATE_VERIFIED;
}

// After rejecting/ignoring an inbound SecureIdent packet, clear to none.
inline DWORD Ed2kSecureIdentStateAfterRejectedResponse()
{
	return ED2K_SECUREIDENT_STATE_NONE;
}

// SecureIdent is authentication/trust only — never a prerequisite for ED2K
// Hello, source use, or file transfer.
inline BOOL Ed2kRequiresSecureIdentForTransfer()
{
	return FALSE;
}

// The RSA signature covers the verifier public key. An inbound challenge
// must request that key unless this connection already stored it or already
// sent a challenge. Hello advertisement 0 still allows this reply.
inline BOOL Ed2kSecureIdentShouldRequestPeerKey(BYTE nPeerKeyLen, DWORD nChallengeFor)
{
	return nPeerKeyLen == 0 && nChallengeFor == 0;
}
