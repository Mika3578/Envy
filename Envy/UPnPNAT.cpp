//
// UPnPNAT.cpp
//
// This file is part of Envy (getenvy.com) © 2016-2018
// Portions copyright Shareaza 2014 and PeerProject 2014-2015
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
#include "Envy.h"
#include "Settings.h"
#include "Network.h"
#include "UPnPNAT.h"

#ifdef _DEBUG
#undef THIS_FILE
static char THIS_FILE[] = __FILE__;
#define new DEBUG_NEW
#endif	// Debug

CUPnPNAT::CUPnPNAT()
	: m_nExternalTCPPort	( 0 )
	, m_nExternalUDPPort	( 0 )
{
}

CUPnPNAT::~CUPnPNAT()
{
	StopAsyncFind();
}

void CUPnPNAT::StartDiscovery()
{
	BeginThread( "UPnPNAT" );
}

void CUPnPNAT::StopAsyncFind()
{
	CloseThread();
}

namespace
{
LPCWSTR NatProtocolName(PortMappingProtocol protocol)
{
	return protocol == PortMappingProtocol::Udp ? L"UDP" : L"TCP";
}

// NATUPnP can report E_FAIL for a missing key or an unavailable gateway.
// Only a complete enumeration proves absence when direct lookup fails.
HRESULT ReadNatMapping(IStaticPortMappingCollection* collection, WORD port,
                       const CComBSTR& protocol, CComPtr<IStaticPortMapping>& entry)
{
	entry.Release();
	if (SUCCEEDED(collection->get_Item(port, protocol, &entry)) && entry)
		return S_OK;
	entry.Release();

	CComPtr<IUnknown> unknown;
	HRESULT hr = collection->get__NewEnum(&unknown);
	if (FAILED(hr))
		return hr;
	CComQIPtr<IEnumVARIANT> enumerator(unknown);
	if (!enumerator)
		return E_NOINTERFACE;

	// UPnP exposes the mapping table size as a 16-bit value.
	for (unsigned index = 0; index <= UINT16_MAX; ++index)
	{
		CComVariant value;
		ULONG fetched = 0;
		hr = enumerator->Next(1, &value, &fetched);
		if (hr == S_FALSE && !fetched)
			return S_FALSE;
		if (hr != S_OK || fetched != 1)
			return FAILED(hr) ? hr : E_FAIL;

		IUnknown* object = value.vt == VT_DISPATCH ? value.pdispVal : (value.vt == VT_UNKNOWN ? value.punkVal : nullptr);
		CComQIPtr<IStaticPortMapping> candidate(object);
		long candidatePort = 0;
		CComBSTR candidateProtocol;
		if (!candidate || FAILED(candidate->get_ExternalPort(&candidatePort)) ||
		    FAILED(candidate->get_Protocol(&candidateProtocol)))
			return E_FAIL;
		if (candidatePort == port && CString(candidateProtocol).CompareNoCase(protocol) == 0)
		{
			entry = candidate;
			return S_OK;
		}
	}
	return E_FAIL;
}

bool NatMappingMatches(IStaticPortMapping* entry, LPCWSTR localIP, WORD port)
{
	CComBSTR client;
	long externalPort = 0, internalPort = 0;
	VARIANT_BOOL enabled = VARIANT_FALSE;
	return entry && SUCCEEDED(entry->get_InternalClient(&client)) &&
	       SUCCEEDED(entry->get_ExternalPort(&externalPort)) && externalPort == port &&
	       SUCCEEDED(entry->get_InternalPort(&internalPort)) && SUCCEEDED(entry->get_Enabled(&enabled)) &&
	       PortMappingEndpointMatches(port, internalPort, CString(client).CompareNoCase(localIP) == 0, enabled == VARIANT_TRUE);
}
}

void CUPnPNAT::RemoveOwnedMapping(IStaticPortMappingCollection* collection, PortMappingProtocol protocol)
{
	WORD& port = protocol == PortMappingProtocol::Udp ? m_nExternalUDPPort : m_nExternalTCPPort;
	if (!port)
		return;

	const CComBSTR name(NatProtocolName(protocol));
	CComPtr<IStaticPortMapping> entry;
	const HRESULT read = ReadNatMapping(collection, port, name, entry);
	if (read == S_FALSE)
	{
		port = 0;
		return;
	}
	CComBSTR description;
	if (FAILED(read) || !entry || FAILED(entry->get_Description(&description)))
	{
		theApp.Message(MSG_DEBUG, L"UPnP could not confirm ownership of %s port %u.", NatProtocolName(protocol), port);
		return;
	}
	const CString reported(description);
	if (!PortMappingIsOwned<wchar_t>(m_sMappingOwner.GetString(), reported.GetString()))
	{
		port = 0;
		return;
	}

	const HRESULT removed = collection->Remove(port, name);
	if (SUCCEEDED(removed))
		port = 0;
	else
		theApp.Message(MSG_DEBUG, L"UPnP failed to unmap %s port %u, error %d.", NatProtocolName(protocol), port, removed);
}

void CUPnPNAT::DeletePorts()
{
	if (!m_nExternalTCPPort && !m_nExternalUDPPort)
		return;

	CComPtr<IUPnPNAT> nat;
	HRESULT hr = nat.CoCreateInstance(__uuidof(UPnPNAT));
	CComPtr<IStaticPortMappingCollection> collection;
	if (SUCCEEDED(hr) && nat)
		hr = nat->get_StaticPortMappingCollection(&collection);
	if (FAILED(hr) || !collection)
	{
		theApp.Message(MSG_DEBUG, L"UPnP failed to get mapping collection, error %d.", hr);
		return;
	}

	RemoveOwnedMapping(collection, PortMappingProtocol::Tcp);
	RemoveOwnedMapping(collection, PortMappingProtocol::Udp);
}

bool CUPnPNAT::IsAsyncFindRunning()
{
	return IsThreadAlive();
}

void CUPnPNAT::OnRun()
{
	const WORD nPort = Network.GetListenPort();
	if (!nPort)
		return;

	BOOL bSuccess = FALSE;

	CComPtr< IUPnPNAT > pNat;
	HRESULT hr = pNat.CoCreateInstance( __uuidof( UPnPNAT ) );
	if ( SUCCEEDED( hr ) && pNat )
	{
		// Retrieve the mappings collection
		CComPtr< IStaticPortMappingCollection >	pCollection;
		for ( int i = 0; i < 5 && IsThreadEnabled(); ++i )
		{
			pCollection.Release();
			hr = pNat->get_StaticPortMappingCollection( &pCollection );
			if ( SUCCEEDED( hr ) && pCollection )
				break;

			Sleep( 1000 );
		}
		if ( SUCCEEDED( hr ) && pCollection )
		{
			// Retrieve local IP address
			ULONG ulOutBufLen = sizeof( IP_ADAPTER_INFO );
			auto_array< char > pAdapterInfo( new char[ ulOutBufLen ] );
			ULONG ret = GetAdaptersInfo( (PIP_ADAPTER_INFO)pAdapterInfo.get(), &ulOutBufLen );
			if ( ret == ERROR_BUFFER_OVERFLOW )
			{
				pAdapterInfo.reset( new char[ ulOutBufLen ] );
				ret = GetAdaptersInfo( (PIP_ADAPTER_INFO)pAdapterInfo.get(), &ulOutBufLen );
			}
			if ( ret == NO_ERROR )
			{
				IP_ADAPTER_INFO& pInfo = *(PIP_ADAPTER_INFO)pAdapterInfo.get();
				CString strLocalIP( (LPCSTR)( pInfo.IpAddressList.IpAddress.String ) );

				const auto verify = [&](PortMappingProtocol protocol)
				{
					CComPtr<IStaticPortMapping> entry;
					const CComBSTR name(NatProtocolName(protocol));
					return ReadNatMapping(pCollection, nPort, name, entry) == S_OK &&
					       NatMappingMatches(entry, strLocalIP, nPort);
				};
				for (int i = 0; i < 5 && IsThreadEnabled(); ++i)
				{
					bSuccess = TryPortMappingPair(PortMappingProtocol::Tcp, [&](PortMappingProtocol protocol)
					                              { return MapPort(pCollection, strLocalIP, nPort, protocol); }, [&](PortMappingProtocol protocol)
					                              { RemoveOwnedMapping(pCollection, protocol); }, [&]
					                              { return IsThreadEnabled() && PortMappingMatchesListener(Network.GetListenPort(), nPort); }, verify, [&]
					                              { return Network.OnMapSuccess(nPort, m_sExternalAddress.IsEmpty() ? nullptr : m_sExternalAddress.GetString()); });
					if (bSuccess || !PortMappingMatchesListener(Network.GetListenPort(), nPort))
						break;
					Sleep(200);
				}
			}
			else
				theApp.Message( MSG_DEBUG, L"UPnP failed to get local IP address, error %u.", ret );
		}
		else
			theApp.Message( MSG_DEBUG, L"UPnP failed to get mapping collection, error %d.", hr );
	}
	else
		theApp.Message( MSG_DEBUG, L"UPnP failed to connect to UPnPNAT subsystem, error %d.", hr );

	if (!IsThreadEnabled() || Network.GetListenPort() != nPort)
		return;

	if (!bSuccess)
		Network.OnMapFailed(nPort);
}

PortMappingStep CUPnPNAT::MapPort(IStaticPortMappingCollection* collection, LPCWSTR localIP,
                                  WORD port, PortMappingProtocol protocol)
{
	if (m_sMappingOwner.IsEmpty())
		return { false, false };

	WORD& ownedPort = protocol == PortMappingProtocol::Udp ? m_nExternalUDPPort : m_nExternalTCPPort;
	if (ownedPort && ownedPort != port)
	{
		RemoveOwnedMapping(collection, protocol);
		if (ownedPort)
			return { false, false };
	}

	const CComBSTR name(NatProtocolName(protocol));
	CComPtr<IStaticPortMapping> entry;
	const HRESULT lookup = ReadNatMapping(collection, port, name, entry);
	if (FAILED(lookup))
		return { false, false };

	bool created = false;
	if (lookup == S_FALSE)
	{
		const HRESULT add = collection->Add(port, name, port, CComBSTR(localIP),
		                                    VARIANT_TRUE, CComBSTR(m_sMappingOwner), &entry);
		if (FAILED(add))
			return { false, false };
		ownedPort = port;
		created = true;
		if (ReadNatMapping(collection, port, name, entry) != S_OK)
			return { false, true };
	}

	const bool usable = NatMappingMatches(entry, localIP, port);

	if (usable)
	{
		CComBSTR address;
		m_sExternalAddress.Empty();
		if (SUCCEEDED(entry->get_ExternalIPAddress(&address)))
			m_sExternalAddress = address;
	}
	else if (!created && ownedPort == port)
		RemoveOwnedMapping(collection, protocol);
	return { usable, created };
}
