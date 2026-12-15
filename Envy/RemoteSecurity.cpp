//
 // RemoteSecurity.cpp
 //
 // Security utilities for Envy remote web interface
 // Part of Envy (getenvy.com) © 2016-2026
 //

#include "StdAfx.h"
#include "RemoteSecurity.h"
#include "RemoteCidrPrefix.h"
#include "RemoteAccessValidate.h"
#include "RemoteBase64.h"
#include "RemotePasswordPolicy.h"
#include "Settings.h"
#include "SecureRandom.h"
#include <bcrypt.h>

#pragma comment(lib, "bcrypt.lib")
#include <vector>
#include <sstream>
#include <iphlpapi.h>  // For GetAdaptersInfo
#include <ws2tcpip.h>  // For inet_pton

#pragma comment(lib, "iphlpapi.lib") // Link IP helper API library

// Session storage
std::map<std::string, RemoteSession> CRemoteSecurity::m_sessions;
CCriticalSection CRemoteSecurity::m_sessionLock;

// Brute force protection
std::map<uint32_t, CRemoteSecurity::FailedLoginAttempt> CRemoteSecurity::m_failedLogins;
CCriticalSection CRemoteSecurity::m_failedLoginLock;

/////////////////////////////////////////////////////////////////////////////
// IP Access Control

bool CRemoteSecurity::IsRemoteAccessAllowed(const IN_ADDR& clientIP)
{
	return IsRemoteAccessAllowed(clientIP, NULL);
}

bool CRemoteSecurity::IsRemoteAccessAllowed(const IN_ADDR& clientIP, LPCTSTR pszClientAddress)
{
	const bool bAllowExternal = Settings.Remote.AllowExternal != FALSE;
	const bool bAllowWAN = Settings.Remote.AllowWAN != FALSE;
	const bool bAllowLAN = Settings.Remote.AllowLAN != FALSE;
	const bool bHasCidr = !Settings.Remote.AllowedCIDRs.empty();

	bool bPrivate = false;
	bool bSubnet = false;
	bool bInCidr = false;

	// Defer adapter/CIDR work until Core could still use those results.
	// IPv4-only helpers must not consult SOCKADDR_IN when AcceptFrom stored an
	// IPv6 peer string in m_sAddress; those bytes are not the peer (D-017).
	const bool bIpv6Peer =
	    pszClientAddress != NULL && _tcschr(pszClientAddress, _T(':')) != NULL;
	if (!bIpv6Peer && !RemoteClientIsLoopback(clientIP, pszClientAddress))
	{
		const RemoteBindKind bindKind =
		    ClassifyRemoteBindAddress(Settings.Remote.BindAddress);
		if (bindKind == RemoteBindKind::NonLocalhost &&
		    !bAllowExternal && !bAllowWAN)
		{
			bInCidr = bHasCidr && IsInCIDRList(clientIP, Settings.Remote.AllowedCIDRs);
			if (bAllowLAN && !(bHasCidr && bInCidr))
			{
				bPrivate = IsPrivateIP(clientIP);
				bSubnet = !bPrivate && IsLocalSubnet(clientIP);
			}
		}
	}

	return RemoteAccessAllowedCore(
	    clientIP,
	    pszClientAddress,
	    bAllowExternal,
	    bAllowWAN,
	    bAllowLAN,
	    bHasCidr,
	    Settings.Remote.BindAddress,
	    bPrivate,
	    bSubnet,
	    bInCidr);
}

bool CRemoteSecurity::IsPrivateIP(const IN_ADDR& ip)
{
	// RFC1918 private address ranges
	uint32_t addr = ntohl(ip.s_addr);

	// 10.0.0.0/8
	if ((addr & 0xFF000000) == 0x0A000000) return true;

	// 172.16.0.0/12
	if ((addr & 0xFFF00000) == 0xAC100000) return true;

	// 192.168.0.0/16
	if ((addr & 0xFFFF0000) == 0xC0A80000) return true;

	return false;
}

bool CRemoteSecurity::IsLocalSubnet(const IN_ADDR& ip)
{
	// For Windows, we can use GetAdaptersInfo to get local network interfaces
	// and check if the client IP is on the same subnet as any local interface

	PIP_ADAPTER_INFO pAdapterInfo = NULL;
	PIP_ADAPTER_INFO pAdapter = NULL;
	DWORD dwRetVal = 0;
	ULONG ulOutBufLen = sizeof(IP_ADAPTER_INFO);

	// Make an initial call to GetAdaptersInfo to get the necessary size
	if (GetAdaptersInfo(pAdapterInfo, &ulOutBufLen) == ERROR_BUFFER_OVERFLOW) {
		pAdapterInfo = (IP_ADAPTER_INFO*)malloc(ulOutBufLen);
		if (pAdapterInfo == NULL) {
			return false; // Memory allocation failed
		}
	}

	if ((dwRetVal = GetAdaptersInfo(pAdapterInfo, &ulOutBufLen)) == NO_ERROR) {
		pAdapter = pAdapterInfo;
		while (pAdapter) {
			// Check each IP address of this adapter
			PIP_ADDR_STRING pAddrString = &pAdapter->IpAddressList;
			PIP_ADDR_STRING pMaskString = &pAdapter->IpAddressList;

			while (pAddrString) {
				if (strcmp(pAddrString->IpAddress.String, "0.0.0.0") != 0) {
					// Parse adapter IP and subnet mask
					IN_ADDR adapterIP, adapterMask;
					if (inet_pton(AF_INET, pAddrString->IpAddress.String, &adapterIP) == 1 &&
						inet_pton(AF_INET, pAddrString->IpMask.String, &adapterMask) == 1) {

						// Check if client IP is on the same subnet
						if ((ip.s_addr & adapterMask.s_addr) == (adapterIP.s_addr & adapterMask.s_addr)) {
							free(pAdapterInfo);
							return true;
						}
					}
				}
				pAddrString = pAddrString->Next;
			}
			pAdapter = pAdapter->Next;
		}
	}

	if (pAdapterInfo) {
		free(pAdapterInfo);
	}

	return false; // Not on local subnet
}

bool CRemoteSecurity::IsInCIDRList(const IN_ADDR& ip, const std::set<CString>& cidrs)
{
	// Parse CIDR ranges and check if IP is within any range
	// Format: "192.168.1.0/24"
	for (std::set<CString>::const_iterator it = cidrs.begin(); it != cidrs.end(); ++it) {
		const CString& cidr = *it;
		if (IsIPInCIDR(ip, cidr)) {
			return true;
		}
	}
	return false;
}

// Helper function to check if an IP is within a CIDR range
bool CRemoteSecurity::IsIPInCIDR(const IN_ADDR& ip, const CString& cidr)
{
	// Parse CIDR notation: "192.168.1.0/24"
	int slashPos = cidr.Find('/');
	if (slashPos == -1) {
		return false; // Invalid CIDR format
	}

	CString networkStr = cidr.Left(slashPos);
	CString prefixStr = cidr.Mid(slashPos + 1);

	// Parse prefix length strictly: a malformed suffix must not become /0.
	const int prefixLen = ParseRemoteCidrPrefix(prefixStr);
	if (prefixLen < 0)
	{
		return false; // Invalid prefix length
	}

	// Parse network address
	IN_ADDR networkAddr;
	if (inet_pton(AF_INET, CT2A(networkStr), &networkAddr) != 1) {
		return false; // Invalid IP address
	}

	// Create subnet mask from prefix length
	uint32_t mask = (prefixLen == 0) ? 0 : (~0U << (32 - prefixLen));

	// Convert to host byte order for comparison
	uint32_t ipHost = ntohl(ip.s_addr);
	uint32_t networkHost = ntohl(networkAddr.s_addr);

	// Check if IP is in the subnet
	return (ipHost & mask) == (networkHost & mask);
}


/////////////////////////////////////////////////////////////////////////////
// Session Management

bool CRemoteSecurity::CreateSession(const IN_ADDR& clientIP, RemoteSession& session)
{
	CQuickLock lock(m_sessionLock);

	RemoteSession fresh;
	fresh.created = GetTickCount64();
	fresh.lastSeen = fresh.created;
	fresh.clientIP = clientIP;

	// Generate cryptographically secure session ID and CSRF token (fail closed)
	if (!GenerateSecureId(32, fresh.sessionId) || !GenerateCSRFToken(fresh.csrfToken)) {
		theApp.Message(MSG_ERROR, L"Remote session creation failed: secure RNG unavailable");
		return false;
	}

	session = fresh;

	// Store session
	m_sessions[session.sessionId] = session;

	// Cleanup expired sessions periodically
	if (m_sessions.size() % 10 == 0) { // Every 10 sessions
		CleanupExpiredSessions();
	}

	return true;
}

bool CRemoteSecurity::ValidateSession(const std::string& sessionId, RemoteSession& session)
{
	CQuickLock lock(m_sessionLock);

	auto it = m_sessions.find(sessionId);
	if (it == m_sessions.end()) {
		return false;
	}

	session = it->second;

	// Check session expiry (30 minutes)
	const uint64_t SESSION_TIMEOUT = 30 * 60 * 1000; // 30 minutes
	if (GetTickCount64() - session.created > SESSION_TIMEOUT) {
		m_sessions.erase(it);
		return false;
	}

	// Update last seen
	session.lastSeen = GetTickCount64();
	it->second.lastSeen = session.lastSeen;

	return true;
}

bool CRemoteSecurity::UpdateSessionActivity(const std::string& sessionId)
{
	CQuickLock lock(m_sessionLock);

	auto it = m_sessions.find(sessionId);
	if (it == m_sessions.end()) {
		return false;
	}

	it->second.lastSeen = GetTickCount64();
	return true;
}

bool CRemoteSecurity::DestroySession(const std::string& sessionId)
{
	CQuickLock lock(m_sessionLock);

	auto it = m_sessions.find(sessionId);
	if (it != m_sessions.end()) {
		m_sessions.erase(it);
		return true;
	}

	return false;
}

void CRemoteSecurity::CleanupExpiredSessions()
{
	const uint64_t SESSION_TIMEOUT = 30 * 60 * 1000; // 30 minutes
	uint64_t now = GetTickCount64();

	for (auto it = m_sessions.begin(); it != m_sessions.end(); ) {
		if (now - it->second.created > SESSION_TIMEOUT) {
			it = m_sessions.erase(it);
		} else {
			++it;
		}
	}
}

/////////////////////////////////////////////////////////////////////////////
// Brute Force Protection

bool CRemoteSecurity::CheckLoginThrottle(const IN_ADDR& clientIP)
{
	CQuickLock lock(m_failedLoginLock);

	uint32_t ipKey = clientIP.s_addr;
	auto it = m_failedLogins.find(ipKey);

	if (it == m_failedLogins.end()) {
		return true; // No failed attempts
	}

	FailedLoginAttempt& attempt = it->second;
	uint64_t now = GetTickCount64();

	// Reset counter if window has passed (5 minutes)
	const uint64_t THROTTLE_WINDOW = 5 * 60 * 1000;
	if (now - attempt.firstAttempt > THROTTLE_WINDOW) {
		m_failedLogins.erase(it);
		return true;
	}

	// Check if too many attempts
	const uint32_t MAX_ATTEMPTS = 5;
	if (attempt.count >= MAX_ATTEMPTS) {
		// Temporary ban for remaining window time
		return false;
	}

	return true;
}

void CRemoteSecurity::RecordFailedLogin(const IN_ADDR& clientIP)
{
	CQuickLock lock(m_failedLoginLock);

	uint32_t ipKey = clientIP.s_addr;
	uint64_t now = GetTickCount64();

	auto it = m_failedLogins.find(ipKey);
	if (it == m_failedLogins.end()) {
		FailedLoginAttempt attempt = {1, now, now};
		m_failedLogins[ipKey] = attempt;
	} else {
		it->second.count++;
		it->second.lastAttempt = now;
	}

	// Cleanup old entries periodically
	if (m_failedLogins.size() % 50 == 0) {
		CleanupExpiredFailedLogins();
	}
}

void CRemoteSecurity::CleanupExpiredFailedLogins()
{
	const uint64_t CLEANUP_WINDOW = 10 * 60 * 1000; // 10 minutes
	uint64_t now = GetTickCount64();

	for (auto it = m_failedLogins.begin(); it != m_failedLogins.end(); ) {
		if (now - it->second.lastAttempt > CLEANUP_WINDOW) {
			it = m_failedLogins.erase(it);
		} else {
			++it;
		}
	}
}

/////////////////////////////////////////////////////////////////////////////
// CSRF Protection

bool CRemoteSecurity::ValidateCSRFToken(const std::string& sessionId, const std::string& token)
{
	CQuickLock lock(m_sessionLock);

	auto it = m_sessions.find(sessionId);
	if (it == m_sessions.end()) {
		return false;
	}

	return (it->second.csrfToken == token);
}

/////////////////////////////////////////////////////////////////////////////
// Security Headers

void CRemoteSecurity::AddSecurityHeaders(CString& headers, bool isSecureConnection)
{
	headers += L"Cache-Control: no-store\r\n";
	headers += L"X-Content-Type-Options: nosniff\r\n";
	headers += L"X-Frame-Options: DENY\r\n";
	headers += L"Referrer-Policy: no-referrer\r\n";
	headers += L"Content-Security-Policy: default-src 'self'\r\n";

	// Add HSTS only for HTTPS connections
	if (isSecureConnection) {
		headers += L"Strict-Transport-Security: max-age=31536000; includeSubDomains\r\n";
	}
}

/////////////////////////////////////////////////////////////////////////////
// Helper Functions

bool CRemoteSecurity::GenerateSecureId(size_t length, std::string& out)
{
	// length is hex character count (even); CSPRNG only — fail closed (#78)
	return SecureRandomHexId(length, out);
}

bool CRemoteSecurity::GenerateCSRFToken(std::string& out)
{
	return GenerateSecureId(32, out); // 128-bit token as 32 hex chars
}

/////////////////////////////////////////////////////////////////////////////
// Password Hashing with PBKDF2-HMAC-SHA256 (#79)

bool CRemoteSecurity::DerivePbkdf2Sha256(const std::string& password, const BYTE* pSalt, ULONG nSaltLen,
	ULONG nIterations, BYTE* pOut, ULONG nOutLen)
{
	if ( ! pSalt || nSaltLen == 0 || ! pOut || nOutLen == 0 || nIterations == 0 )
		return false;

	BCRYPT_ALG_HANDLE hPrf = nullptr;
	NTSTATUS status = BCryptOpenAlgorithmProvider( &hPrf, BCRYPT_SHA256_ALGORITHM,
		nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG );
	if ( ! BCRYPT_SUCCESS( status ) || ! hPrf )
		return false;

	status = BCryptDeriveKeyPBKDF2( hPrf,
		reinterpret_cast< PUCHAR >( const_cast< char* >( password.data() ) ),
		static_cast< ULONG >( password.size() ),
		const_cast< PUCHAR >( pSalt ), nSaltLen,
		nIterations, pOut, nOutLen, 0 );

	BCryptCloseAlgorithmProvider( hPrf, 0 );
	return BCRYPT_SUCCESS( status ) != FALSE;
}

bool CRemoteSecurity::HashPasswordPbkdf2(const std::string& password, std::string& hashOutput)
{
	BYTE salt[ REMOTE_PBKDF2_SALT_BYTES ];
	NTSTATUS rngStatus = BCryptGenRandom( nullptr, salt, sizeof( salt ), BCRYPT_USE_SYSTEM_PREFERRED_RNG );
	if ( ! BCRYPT_SUCCESS( rngStatus ) )
		return false;

	BYTE derived[ REMOTE_PBKDF2_KEY_BYTES ];
	if ( ! DerivePbkdf2Sha256( password, salt, sizeof( salt ),
		REMOTE_PBKDF2_ITERATIONS, derived, sizeof( derived ) ) )
		return false;

	const std::string saltB64 = Base64Encode( salt, sizeof( salt ) );
	const std::string hashB64 = Base64Encode( derived, sizeof( derived ) );

	char buffer[ 512 ];
	sprintf_s( buffer, sizeof( buffer ), "pbkdf2-sha256:%lu:%s:%s",
		REMOTE_PBKDF2_ITERATIONS, saltB64.c_str(), hashB64.c_str() );
	hashOutput = buffer;
	SecureZeroMemory( derived, sizeof( derived ) );
	SecureZeroMemory( salt, sizeof( salt ) );
	return true;
}

bool CRemoteSecurity::VerifyPasswordPbkdf2(const std::string& password, const std::string& hashString)
{
	std::vector< std::string > parts = SplitString( hashString, ':' );
	if ( parts.size() != 4 || parts[ 0 ] != "pbkdf2-sha256" )
		return false;

	const ULONG nIterations = static_cast< ULONG >( strtoul( parts[ 1 ].c_str(), nullptr, 10 ) );
	if ( nIterations < 10000 || nIterations > 10000000 )
		return false;

	std::vector< BYTE > salt = Base64Decode( parts[ 2 ] );
	std::vector< BYTE > expected = Base64Decode( parts[ 3 ] );
	if ( salt.size() < 8 || expected.size() != REMOTE_PBKDF2_KEY_BYTES )
		return false;

	BYTE derived[ REMOTE_PBKDF2_KEY_BYTES ];
	if ( ! DerivePbkdf2Sha256( password, salt.data(), static_cast< ULONG >( salt.size() ),
		nIterations, derived, sizeof( derived ) ) )
		return false;

	const bool bOk = ConstantTimeCompare( derived, expected.data(), REMOTE_PBKDF2_KEY_BYTES );
	SecureZeroMemory( derived, sizeof( derived ) );
	return bOk;
}

bool CRemoteSecurity::HashPassword(const std::string& password, std::string& hashOutput)
{
	return HashPasswordPbkdf2( password, hashOutput );
}

bool CRemoteSecurity::PasswordNeedsRehash(const std::string& hashString)
{
	return RemotePasswordNeedsRehash( hashString.c_str() ) != FALSE;
}

bool CRemoteSecurity::VerifyPassword(const std::string& password, const std::string& hashString)
{
	std::vector< std::string > parts = SplitString( hashString, ':' );

	if ( parts.size() == 4 && parts[ 0 ] == "pbkdf2-sha256" )
		return VerifyPasswordPbkdf2( password, hashString );

	if ( parts.size() == 3 && parts[ 0 ] == "sha256-salted" )
		return FallbackVerifyPassword( password, hashString );

	// Legacy settings SHA1 (exactly 40 hex chars) — UTF-16 heritage from PageSettingsRemote
	return VerifyLegacySHA1( password, hashString );
}

bool CRemoteSecurity::FallbackHashPassword(const std::string& password, std::string& hashOutput)
{
	// Intermediate format only; new passwords use PBKDF2 (#79). Salt via CSPRNG (#78).
	const size_t SALT_LENGTH = 16;

	std::vector<BYTE> salt(SALT_LENGTH);
	if (!SecureRandomFill(salt.data(), SALT_LENGTH)) {
		theApp.Message(MSG_ERROR, L"Remote password salt generation failed: secure RNG unavailable");
		return false;
	}

	std::string combined = std::string( reinterpret_cast< char* >( salt.data() ), SALT_LENGTH ) + password;

	CSHA256 sha256;
	sha256.Add( reinterpret_cast< const BYTE* >( combined.c_str() ), combined.length() );
	Hashes::Sha256Hash hash;
	sha256.GetHash( &hash[ 0 ] );

	std::string saltB64 = Base64Encode( salt.data(), SALT_LENGTH );
	std::string hashB64 = Base64Encode( &hash[ 0 ], 32 );

	char buffer[ 256 ];
	sprintf_s( buffer, sizeof( buffer ), "sha256-salted:%s:%s", saltB64.c_str(), hashB64.c_str() );
	hashOutput = buffer;

	return true;
}

bool CRemoteSecurity::FallbackVerifyPassword(const std::string& password, const std::string& hashString)
{
	std::vector< std::string > parts = SplitString( hashString, ':' );
	if ( parts.size() != 3 || parts[ 0 ] != "sha256-salted" )
		return false;

	std::vector< BYTE > salt = Base64Decode( parts[ 1 ] );
	std::vector< BYTE > expectedHash = Base64Decode( parts[ 2 ] );

	if ( salt.empty() || expectedHash.size() != 32 )
		return false;

	std::string combined = std::string( reinterpret_cast< char* >( salt.data() ), salt.size() ) + password;

	CSHA256 sha256;
	sha256.Add( reinterpret_cast< const BYTE* >( combined.c_str() ), combined.length() );
	Hashes::Sha256Hash computedHash;
	sha256.GetHash( &computedHash[ 0 ] );

	return ConstantTimeCompare( &computedHash[ 0 ], expectedHash.data(), 32 );
}

bool CRemoteSecurity::VerifyLegacySHA1(const std::string& passwordUtf8, const std::string& hashString)
{
	if ( ! RemoteLegacySha1HashLooksValid( hashString.c_str(), hashString.length() ) )
		return false;

	// Settings historically stored SHA1 of UTF-16LE password bytes.
	CA2W wide( passwordUtf8.c_str(), CP_UTF8 );
	const size_t nWideBytes = wcslen( wide ) * sizeof( WCHAR );

	CSHA sha1;
	sha1.Add( reinterpret_cast< const BYTE* >( static_cast< LPCWSTR >( wide ) ), nWideBytes );
	Hashes::Sha1Hash computedHash;
	sha1.GetHash( &computedHash[ 0 ] );
	computedHash.validate();

	CString computedCStr = computedHash.toString();
	CT2A computedStr( computedCStr );
	const size_t nComputed = strlen( computedStr );
	if ( nComputed != 40 )
		return false;

	return ConstantTimeCompare( static_cast< const char* >( computedStr ), hashString.c_str(), 40 );
}

/////////////////////////////////////////////////////////////////////////////
// Helper Functions

std::vector<std::string> CRemoteSecurity::SplitString(const std::string& str, char delimiter)
{
	std::vector<std::string> tokens;
	std::string token;
	std::istringstream tokenStream(str);
	while (std::getline(tokenStream, token, delimiter)) {
		tokens.push_back(token);
	}
	return tokens;
}

std::string CRemoteSecurity::Base64Encode(const BYTE* data, size_t length)
{
	return RemoteBase64Encode( reinterpret_cast< const uint8_t* >( data ), length );
}

std::vector<BYTE> CRemoteSecurity::Base64Decode(const std::string& encoded)
{
	// Simple base64 decoding (you might want to use a proper base64 library)
	static const std::string base64Chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	std::vector<BYTE> decoded;

	uint32_t val = 0;
	int valb = -8;
	for (size_t i = 0; i < encoded.length(); ++i) {
		char c = encoded[i];
		if (c == '=') break;
		size_t pos = base64Chars.find(c);
		if (pos == std::string::npos) continue;

		val = (val << 6) + static_cast<uint32_t>(pos);
		valb += 6;
		if (valb >= 0) {
			decoded.push_back(static_cast<BYTE>((val >> valb) & 0xFF));
			valb -= 8;
		}
	}

	return decoded;
}

bool CRemoteSecurity::ConstantTimeCompare(const void* a, const void* b, size_t length)
{
	const BYTE* pa = static_cast<const BYTE*>(a);
	const BYTE* pb = static_cast<const BYTE*>(b);

	BYTE result = 0;
	for (size_t i = 0; i < length; ++i) {
		result |= pa[i] ^ pb[i];
	}

	return result == 0;
}
