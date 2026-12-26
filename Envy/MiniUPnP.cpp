//
// MiniUPnP.cpp
//
// This file is part of Envy (getenvy.com) © 2016-2018
// Portions copyright Shareaza 2014 and PeerProject 2014-2016
//
// Envy is free software. You may redistribute and/or modify it
// under the terms of the GNU Affero General Public License
// as published by the Free Software Foundation (fsf.org);
// version 3 or later at your option. (AGPLv3)
//
// Envy is distributed in the hope that it will be useful,
// but AS-IS WITHOUT ANY WARRANTY; without even implied warranty
// of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
// See the GNU Affero General Public License 3.0 for details:
// (http://www.gnu.org/licenses/agpl.html)
//

#include "StdAfx.h"
#include "Settings.h"
#include "Envy.h"
#include "MiniUPnP.h"
#include "Network.h"
#include "NetworkInterfaceSelector.h"
#include "MiniUPnPIgdPolicy.h"

// MiniUPnPc library
// Copyright (c) 2005-2015 Thomas Bernard
#include <MiniUPnP/miniupnpc.h>
#include <MiniUPnP/upnpcommands.h>
#include <MiniUPnP/upnpdev.h>
#include <MiniUPnP/upnperrors.h>
#pragma comment( lib, "miniupnpc" )

#ifdef _DEBUG
#undef THIS_FILE
static char THIS_FILE[] = __FILE__;
#define new DEBUG_NEW
#endif	// Debug

// clang-format off
namespace
{
	CString MiniUPnPErrorText( int nResult )
	{
		const char* psz = strupnperror( nResult );
		return CString( CA2T( psz ? psz : "unknown" ) );
	}

	bool MiniUPnPDescUrlAlreadySeen( const char* pszUrl, const char* const* pszSeen, int nSeen )
	{
		if ( ! pszUrl )
			return false;
		for ( int i = 0; i < nSeen; ++i )
		{
			// Exact LOCATION string match: path is case-sensitive.
			if ( pszSeen[ i ] && strcmp( pszSeen[ i ], pszUrl ) == 0 )
				return true;
		}
		return false;
	}

	// Keep unique description URLs that pass keepPredicate; free the rest.
	template< typename TKeepPred >
	UPNPDev* MiniUPnPFilterDevList( UPNPDev* pDevList, TKeepPred keepPred, int* pnKept, int* pnDropped )
	{
		if ( pnKept )
			*pnKept = 0;
		if ( pnDropped )
			*pnDropped = 0;
		if ( ! pDevList )
			return nullptr;

		UPNPDev* pKeepHead = nullptr;
		UPNPDev* pKeepTail = nullptr;
		UPNPDev* pDropHead = nullptr;
		const char* pszSeenUrls[ 64 ] = {};
		int nSeen = 0;

		UPNPDev* pDevice = pDevList;
		while ( pDevice != nullptr )
		{
			UPNPDev* pNext = pDevice->pNext;
			pDevice->pNext = nullptr;

			bool bKeep = keepPred( pDevice );
			if ( bKeep && MiniUPnPDescUrlAlreadySeen( pDevice->descURL, pszSeenUrls, nSeen ) )
				bKeep = false;

			if ( bKeep )
			{
				if ( pDevice->descURL && nSeen < static_cast< int >( _countof( pszSeenUrls ) ) )
					pszSeenUrls[ nSeen++ ] = pDevice->descURL;
				if ( ! pKeepHead )
					pKeepHead = pDevice;
				else
					pKeepTail->pNext = pDevice;
				pKeepTail = pDevice;
				if ( pnKept )
					++( *pnKept );
			}
			else
			{
				pDevice->pNext = pDropHead;
				pDropHead = pDevice;
				if ( pnDropped )
					++( *pnDropped );
			}

			pDevice = pNext;
		}

		if ( pDropHead )
			freeUPNPDevlist( pDropHead );

		return pKeepHead;
	}

	void MiniUPnPLogSsdpList( UPNPDev* pDevList )
	{
		for ( UPNPDev* pDevice = pDevList; pDevice != nullptr; pDevice = pDevice->pNext )
		{
			theApp.Message( MSG_DEBUG,
				L"UPnP SSDP device: location=%s ST=%s",
				(LPCTSTR)CA2T( pDevice->descURL ),
				(LPCTSTR)CA2T( pDevice->st ) );
		}
	}

	// Targeted NAT search list (one SSDP wait window via searchalltypes=1).
	// IGD:2 / WANIP:2 are valid UDA types even though MiniUPnPc 2.0's stock
	// upnpDiscover() leaves them under #if 0.
	const char* const* MiniUPnPTargetedIgdDeviceTypes()
	{
		static const char* const kTypes[] =
		{
			"urn:schemas-upnp-org:device:InternetGatewayDevice:2",
			"urn:schemas-upnp-org:device:InternetGatewayDevice:1",
			"urn:schemas-upnp-org:service:WANIPConnection:2",
			"urn:schemas-upnp-org:service:WANIPConnection:1",
			"urn:schemas-upnp-org:service:WANPPPConnection:1",
			nullptr
		};
		return kTypes;
	}

	const char* const* MiniUPnPRootdeviceDeviceTypes()
	{
		static const char* const kTypes[] =
		{
			"upnp:rootdevice",
			nullptr
		};
		return kTypes;
	}

	// Consume pRootList (always freed). Sets *pnResult to GetValidIGD code,
	// or UPNP_UNKNOWN_DEVICE for non-IGD / 0 when no candidate remained
	// after filtering.
	bool MiniUPnPValidateGatewayRootDevice(
		UPNPDev* pRootList,
		UPNPUrls* pUrls,
		IGDdatas* pData,
		char* pszInternalIP,
		size_t nInternalIPChars,
		int* pnResult )
	{
		if ( ! pUrls || ! pData || ! pszInternalIP || ! pnResult )
		{
			if ( pRootList )
				freeUPNPDevlist( pRootList );
			return false;
		}

		if ( ! pRootList || ! pRootList->descURL )
		{
			if ( pRootList )
				freeUPNPDevlist( pRootList );
			*pnResult = 0;
			return false;
		}

		theApp.Message( MSG_INFO,
			L"UPnP trying gateway root-device fallback: %s",
			(LPCTSTR)CA2T( pRootList->descURL ) );

		const bool bLooksWps = MiniUPnPSsdpLooksLikeNonIgd( pRootList->descURL, pRootList->st );
		*pnResult = UPNP_GetValidIGD(
			pRootList, pUrls, pData, pszInternalIP, static_cast< int >( nInternalIPChars ), nullptr, 0 );
		freeUPNPDevlist( pRootList );

		if ( MiniUPnPIgdResultAllowsWanCommands( *pnResult ) )
			return true;

		if ( MiniUPnPIgdResultOwnsUrls( *pnResult ) )
			FreeUPNPUrls( pUrls );
		*pUrls = {};
		theApp.Message( MSG_ERROR,
			bLooksWps
				? L"UPnP gateway root device exposes WFA/WPS only; no usable IGD WAN service."
				: L"UPnP gateway root device does not expose a usable IGD WAN service." );
		*pnResult = UPNP_UNKNOWN_DEVICE;
		return false;
	}
}
// clang-format on


CMiniUPnP::CMiniUPnP() = default;

CMiniUPnP::~CMiniUPnP()
{
	StopAsyncFind();
}

void CMiniUPnP::StartDiscovery()
{
	CQuickLock lock(m_pLifecycle);
	if (!m_shutdown.stopping && !IsThreadAlive() && !BeginThread("MiniUPnP"))
		Network.OnMapFailed(Network.GetListenPort());
}

void CMiniUPnP::StopWorker(bool remove)
{
	CQuickLock lock(m_pLifecycle);
	m_shutdown.Run(remove, [this]
	               { CloseThread(INFINITE); }, [this]
	               { CleanOwnedMappings(0); });
}

void CMiniUPnP::StopAsyncFind()
{
	StopWorker(false);
}

namespace
{
constexpr int UpnpMappingNotFound = 714;

struct MiniUPnPMapping
{
	char client[16] = {};
	char port[6] = {};
	char description[80] = {};
	char enabled[4] = {};

	bool Matches(const char* expectedClient, WORD expectedPort) const
	{
		return PortMappingEndpointMatches(expectedPort, atoi(port), strcmp(client, expectedClient) == 0,
		                                  MiniMappingEnabled(enabled));
	}
};

const char* MiniProtocolName(PortMappingProtocol protocol)
{
	return protocol == PortMappingProtocol::Udp ? "UDP" : "TCP";
}

int ReadMiniMapping(const char* control, const char* service, const char* port,
                    const char* protocol, MiniUPnPMapping& mapping)
{
	// The library leaves optional fields unchanged when the gateway omits them.
	mapping = {};
	return UPNP_GetSpecificPortMappingEntry(control, service, port, protocol, nullptr,
	                                        mapping.client, mapping.port, mapping.description, mapping.enabled, nullptr);
}
}

bool CMiniUPnP::IsCurrentMapping(const OwnedMapping& mapping, WORD port) const
{
	return mapping.port == port && mapping.controlURL == m_sControlURL.GetString() &&
	       mapping.serviceType == m_sServiceType.GetString();
}

bool CMiniUPnP::TryRemoveMapping(const OwnedMapping& mapping)
{
	CStringA portText;
	portText.Format("%u", mapping.port);
	const char* name = MiniProtocolName(mapping.protocol);
	MiniUPnPMapping entry;
	const int read = ReadMiniMapping(mapping.controlURL.c_str(), mapping.serviceType.c_str(), portText, name, entry);
	if (read == UpnpMappingNotFound)
		return true;
	if (read != UPNPCOMMAND_SUCCESS)
	{
		theApp.Message(MSG_DEBUG, L"UPnP could not confirm ownership of %hs port %u: %d.", name, mapping.port, read);
		return false;
	}

	const CStringA owner{ CW2A(m_sMappingOwner) };
	if (!PortMappingIsOwned<char>(owner.GetString(), entry.description))
		return true;

	const int removed = UPNP_DeletePortMapping(mapping.controlURL.c_str(), mapping.serviceType.c_str(), portText, name, nullptr);
	if (removed == UPNPCOMMAND_SUCCESS || removed == UpnpMappingNotFound)
		return true;

	theApp.Message(MSG_DEBUG, L"UPnP failed to unmap %hs port %u: %d.", name, mapping.port, removed);
	return false;
}

void CMiniUPnP::RemoveOwnedMapping(WORD port, PortMappingProtocol protocol)
{
	const auto mapping = std::find_if(m_ownedMappings.begin(), m_ownedMappings.end(), [&](const OwnedMapping& entry)
	                                  { return entry.protocol == protocol && IsCurrentMapping(entry, port); });
	if (mapping != m_ownedMappings.end() && TryRemoveMapping(*mapping))
		m_ownedMappings.erase(mapping);
}

void CMiniUPnP::CleanOwnedMappings(WORD keepPort)
{
	CleanOwnedPortMappings(m_ownedMappings, keepPort, [&](const OwnedMapping& entry)
	                       { return TryRemoveMapping(entry); });
}

void CMiniUPnP::DeletePorts()
{
	StopWorker(true);
}

bool CMiniUPnP::IsAsyncFindRunning()
{
	CQuickLock lock(m_pLifecycle);
	return m_shutdown.stopping || IsThreadAlive();
}

PortMappingStep CMiniUPnP::MapAndVerifyProtocol(PortMappingProtocol protocol, WORD nPort,
                                                const char* pszInternalIP, int& nCommandResult)
{
	const CStringA owner{ CW2A(m_sMappingOwner) };
	if (owner.IsEmpty())
		return { false, false };

	CStringA sPort;
	sPort.Format("%u", nPort);
	const char* name = MiniProtocolName(protocol);
	MiniUPnPMapping entry;
	nCommandResult = ReadMiniMapping(m_sControlURL, m_sServiceType, sPort, name, entry);
	if (nCommandResult == UPNPCOMMAND_SUCCESS)
	{
		const bool usable = entry.Matches(pszInternalIP, nPort);
		if (!usable && PortMappingIsOwned<char>(owner.GetString(), entry.description))
			RemoveOwnedMapping(nPort, protocol);
		return { usable, false };
	}
	if (nCommandResult != UpnpMappingNotFound)
		return { false, false };

	const auto tracked = std::find_if(m_ownedMappings.begin(), m_ownedMappings.end(), [&](const OwnedMapping& record)
	                                  { return record.protocol == protocol && IsCurrentMapping(record, nPort); });
	if (tracked == m_ownedMappings.end())
		m_ownedMappings.push_back({ m_sControlURL.GetString(), m_sServiceType.GetString(), nPort, protocol });

	nCommandResult = UPNP_AddPortMapping(m_sControlURL, m_sServiceType, sPort, sPort,
	                                     pszInternalIP, owner, name, nullptr, nullptr);
	if (nCommandResult != UPNPCOMMAND_SUCCESS)
	{
		theApp.Message(MSG_DEBUG, L"UPnP failed to map %hs port %u: %d (%s).",
		               name, nPort, nCommandResult, (LPCTSTR)MiniUPnPErrorText(nCommandResult));
		return { false, false };
	}

	entry = {};
	nCommandResult = ReadMiniMapping(m_sControlURL, m_sServiceType, sPort, name, entry);
	const bool usable = nCommandResult == UPNPCOMMAND_SUCCESS && entry.Matches(pszInternalIP, nPort);
	if (!usable)
		theApp.Message(MSG_DEBUG, L"UPnP could not verify %hs port %u: %d.", name, nPort, nCommandResult);
	return { usable, true };
}

bool CMiniUPnP::TryMapPortPair(WORD nPort, const char* pszInternalIP, int& nCommandResult)
{
	const auto verify = [&](PortMappingProtocol protocol)
	{
		CStringA port;
		port.Format("%u", nPort);
		MiniUPnPMapping entry;
		nCommandResult = ReadMiniMapping(m_sControlURL, m_sServiceType, port, MiniProtocolName(protocol), entry);
		return nCommandResult == UPNPCOMMAND_SUCCESS && entry.Matches(pszInternalIP, nPort);
	};
	return TryPortMappingPair(PortMappingProtocol::Tcp, [&](PortMappingProtocol protocol)
	                          { return MapAndVerifyProtocol(protocol, nPort, pszInternalIP, nCommandResult); }, [&](PortMappingProtocol protocol)
	                          { RemoveOwnedMapping(nPort, protocol); }, [&]
	                          { return IsThreadEnabled() && PortMappingMatchesListener(Network.GetListenPort(), nPort); }, verify, [&]
	                          { return Network.OnMapSuccess(nPort, (LPCTSTR)CA2T(m_sExternalAddress)); });
}

bool CMiniUPnP::TryMapWithPortRetries(WORD nPort, const char* pszInternalIP, int& nCommandResult)
{
	for ( int i = 0; i < 5 && IsThreadEnabled(); ++i )
	{
		if (TryMapPortPair(nPort, pszInternalIP, nCommandResult))
			return true;

		Sleep( 200 );
	}
	return false;
}

void CMiniUPnP::OnRun()
{
	const WORD nPort = Network.GetListenPort();
	if (!nPort)
		return;

	BOOL bSuccess = FALSE;
	int error = 0;
	// -1 means discovery returned no device list, so no later MiniUPnPc op ran.
	// (UPNP_GetValidIGD uses 0 for failure; UPNPCOMMAND_SUCCESS is also 0.)
	int result = -1;

	// Bind SSDP to the Internet-facing LAN IPv4 (or explicit InBind/InHost).
	CStringA sMulticastInterface;
	LPCSTR pszMulticastInterface = nullptr;
	IN_ADDR oForcedBind = {};
	const IN_ADDR* pForcedBind = nullptr;

	if ( Settings.Connection.InBind && ! Settings.Connection.InHost.IsEmpty() )
	{
		SOCKADDR_IN pBindAddress = {};
		if ( CNetwork::Resolve( Settings.Connection.InHost, 0, &pBindAddress ) &&
			 pBindAddress.sin_addr.s_addr != INADDR_ANY &&
			 pBindAddress.sin_addr.s_addr != INADDR_NONE )
		{
			oForcedBind = pBindAddress.sin_addr;
			pForcedBind = &oForcedBind;
		}
		else
		{
			theApp.Message( MSG_ERROR, L"UPnP MiniUPnPc could not resolve configured bind interface: %s.",
				(LPCTSTR)Settings.Connection.InHost );
		}
	}

	char szDiscoveryAddresses[ NetworkInterfaceSelectorMaxDiscovery ][ 16 ] = {};
	DWORD nDiscoveryGateways[ NetworkInterfaceSelectorMaxDiscovery ] = {};
	ULONG nDiscoveryCount = NetworkInterfaceSelectorMaxDiscovery;
	if ( ! NetworkCollectSsdpDiscoveryIpv4Addresses(
			pForcedBind,
			szDiscoveryAddresses,
			nDiscoveryGateways,
			&nDiscoveryCount ) )
	{
		nDiscoveryCount = 0;
		theApp.Message( MSG_DEBUG, L"UPnP MiniUPnPc found no eligible IPv4 discovery interfaces." );
	}

	UPNPDev* pDevList = nullptr;
	DWORD nSelectedGateway = 0;
	const DWORD nFallbackTimeout =
		Settings.Connection.UPnPTimeout < 2000 ? Settings.Connection.UPnPTimeout : 2000;

	for ( ULONG nTry = 0; nTry < nDiscoveryCount && IsThreadEnabled(); ++nTry )
	{
		sMulticastInterface = szDiscoveryAddresses[ nTry ];
		pszMulticastInterface = sMulticastInterface;
		nSelectedGateway = nDiscoveryGateways[ nTry ];

		char szGateway[ 16 ] = {};
		if ( nSelectedGateway != 0 )
			NetworkFormatIpv4( nSelectedGateway, szGateway, _countof( szGateway ) );

		const DWORD nTimeout = ( nTry == 0 ) ? Settings.Connection.UPnPTimeout : nFallbackTimeout;
		theApp.Message( MSG_DEBUG,
			L"UPnP MiniUPnPc targeted discovery on interface %s (gateway %s).",
			(LPCTSTR)CA2T( pszMulticastInterface ),
			szGateway[ 0 ] ? (LPCTSTR)CA2T( szGateway ) : L"unknown" );

		error = 0;
		const ULONGLONG tDiscoverStart = GetTickCount64();
		// searchalltypes=1: send all targeted M-SEARCH then wait ONE delay window.
		UPNPDev* pRawList = upnpDiscoverDevices(
			MiniUPnPTargetedIgdDeviceTypes(),
			static_cast< int >( nTimeout ),
			pszMulticastInterface,
			nullptr,
			UPNP_LOCAL_PORT_ANY,
			0,
			2,
			&error,
			1 );
		const DWORD nDiscoverMs = static_cast< DWORD >( GetTickCount64() - tDiscoverStart );

		int nResponses = 0;
		for ( UPNPDev* p = pRawList; p != nullptr; p = p->pNext )
			++nResponses;

		if ( pRawList )
			MiniUPnPLogSsdpList( pRawList );

		int nKept = 0;
		int nDropped = 0;
		pDevList = MiniUPnPFilterDevList( pRawList,
			[]( const UPNPDev* pDevice )
			{
				return MiniUPnPIsExplicitIgdAdvertisement( pDevice->st )
					&& ! MiniUPnPSsdpLooksLikeNonIgd( pDevice->descURL, pDevice->st );
			},
			&nKept, &nDropped );

		theApp.Message( MSG_INFO,
			L"UPnP targeted SSDP discovery completed in %u ms: responses=%d IGD candidates=%d.",
			nDiscoverMs, nResponses, nKept );

		// Stop after the preferred interface yields any SSDP activity or a hard error.
		if ( pDevList || nResponses > 0 || error != 0 )
			break;
	}

	char internalIPAddress[ 16 ] = {};
	UPNPUrls urls = {};
	IGDdatas data = {};
	bool bHaveUsableIgd = false;

	if ( pDevList )
	{
		result = UPNP_GetValidIGD(pDevList, &urls, &data, internalIPAddress, sizeof(internalIPAddress), nullptr, 0);
		freeUPNPDevlist( pDevList );
		pDevList = nullptr;

		if ( MiniUPnPIgdResultAllowsWanCommands( result ) )
			bHaveUsableIgd = true;
		else if ( MiniUPnPIgdResultOwnsUrls( result ) )
		{
			FreeUPNPUrls( &urls );
			urls = {};
		}
	}

	if ( ! bHaveUsableIgd && nSelectedGateway != 0 && IsThreadEnabled() )
	{
		char szGateway[ 16 ] = {};
		NetworkFormatIpv4( nSelectedGateway, szGateway, _countof( szGateway ) );

		if ( result == -1 || MiniUPnPIgdResultMeansNoUsableIgd( result ) )
			theApp.Message( MSG_INFO, L"No explicit IGD/WAN service advertisements found." );

		error = 0;
		const ULONGLONG tFallbackStart = GetTickCount64();
		UPNPDev* pRootList = upnpDiscoverDevices(
			MiniUPnPRootdeviceDeviceTypes(),
			static_cast< int >( nFallbackTimeout ),
			pszMulticastInterface,
			nullptr,
			UPNP_LOCAL_PORT_ANY,
			0,
			2,
			&error,
			0 );

		if ( pRootList )
			MiniUPnPLogSsdpList( pRootList );

		int nKept = 0;
		int nDropped = 0;
		const DWORD nGatewayCopy = nSelectedGateway;
		pRootList = MiniUPnPFilterDevList( pRootList,
			[ nGatewayCopy ]( const UPNPDev* pDevice )
			{
				// Gateway-only fallback: keep root-device descriptions hosted by
				// the selected gateway and avoid fetching unrelated LAN device
				// descriptions as NAT candidates.
				if ( ! pDevice->descURL )
					return false;
				return MiniUPnPHttpUrlHostEqualsIpv4( pDevice->descURL, nGatewayCopy );
			},
			&nKept, &nDropped );

		const DWORD nFallbackMs = static_cast< DWORD >( GetTickCount64() - tFallbackStart );
		theApp.Message( MSG_INFO,
			L"UPnP gateway root-device fallback completed in %u ms: candidates=%d.",
			nFallbackMs, nKept );

		if ( MiniUPnPValidateGatewayRootDevice(
				pRootList, &urls, &data, internalIPAddress, sizeof( internalIPAddress ), &result ) )
		{
			bHaveUsableIgd = true;
		}
		else if ( result == 0 )
		{
			theApp.Message( MSG_ERROR,
				L"UPnP: no usable Internet Gateway Device found on gateway %s.",
				(LPCTSTR)CA2T( szGateway ) );
		}
	}
	else if ( ! bHaveUsableIgd && error != 0 && result == -1 )
	{
		theApp.Message( MSG_ERROR, L"UPnP MiniUPnPc discovery failed with error %d.", error );
	}
	else if ( ! bHaveUsableIgd && result == -1 )
	{
		result = 0;
		if ( pszMulticastInterface )
			theApp.Message( MSG_ERROR, L"UPnP MiniUPnPc discovery found no devices on interface %s.",
				(LPCTSTR)CA2T( pszMulticastInterface ) );
		else
			theApp.Message( MSG_ERROR, L"UPnP MiniUPnPc discovery found no devices on the selected Internet-facing IPv4 interfaces." );
	}

	if ( bHaveUsableIgd && MiniUPnPIgdResultAllowsWanCommands( result ) )
	{
		m_sServiceType = data.first.servicetype;
		m_sControlURL = urls.controlURL;
		FreeUPNPUrls( &urls );
		urls = {};

		if (result == UPNP_CONNECTED_IGD)
		{
			theApp.Message( MSG_DEBUG, L"UPnP IGD valid and connected: %s",
				(LPCTSTR)CA2T( m_sControlURL ) );
		}
		else if (result == UPNP_PRIVATEIP_IGD)
		{
			// The mapping still works on this router, but its WAN address is
			// reserved (double NAT / CGNAT), so peers may not reach it.
			theApp.Message(MSG_INFO, L"UPnP IGD connected with a reserved WAN address (double NAT or CGNAT); attempting mapping: %s", (LPCTSTR)CA2T(m_sControlURL));
		}
		else
		{
			theApp.Message( MSG_DEBUG,
				L"UPnP IGD found but reports not connected; attempting mapping: %s",
				(LPCTSTR)CA2T( m_sControlURL ) );
		}

		result = UPNP_GetExternalIPAddress( m_sControlURL, m_sServiceType, m_sExternalAddress.GetBuffer( 16 ) );
		m_sExternalAddress.ReleaseBuffer();
		if ( result == UPNPCOMMAND_SUCCESS && ! m_sExternalAddress.IsEmpty() )
		{
			if (TryMapWithPortRetries(nPort, internalIPAddress, result))
				bSuccess = TRUE;

			// A gateway that no longer answers cannot block mapping on its replacement.
			// Keep its ownership records and retry cleanup on later refreshes.
			CleanOwnedMappings(nPort);
		}
		else
		{
			theApp.Message( MSG_DEBUG,
				L"UPnP failed to get external IP address: %d (%s).",
				result, (LPCTSTR)MiniUPnPErrorText( result ) );
		}
	}
	else
	{
		if ( MiniUPnPIgdResultOwnsUrls( result ) )
			FreeUPNPUrls( &urls );

		if (result == UPNP_UNKNOWN_DEVICE)
		{
			theApp.Message( MSG_ERROR,
				L"UPnP MiniUPnPc found no usable Internet Gateway Device." );
		}
		else if ( result == 0 )
		{
			theApp.Message( MSG_ERROR, L"UPnP: no usable Internet Gateway Device found." );
		}
		else if ( result != -1 )
		{
			theApp.Message( MSG_ERROR, L"UPnP GetValidIGD failed with result %d.", result );
		}
	}

	if (!IsThreadEnabled() || Network.GetListenPort() != nPort)
		return;

	if (!bSuccess)
	{
		if (result != -1 && !MiniUPnPIgdResultMeansNoUsableIgd(result))
			theApp.Message( MSG_ERROR, L"UPnP MiniUPnPc backend failed after discovery (last command result %d).", result );
		Network.OnMapFailed(nPort);
	}
}
