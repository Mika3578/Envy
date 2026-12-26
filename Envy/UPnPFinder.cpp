//
// UPnPFinder.cpp
//
// This file is part of Envy (getenvy.com) © 2016-2018
// Portions copyright Shareaza 2002-2007 and PeerProject 2008-2015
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
#include "UPnPFinder.h"
#include "PortMappingConnectPolicy.h"
#include "Network.h"

#ifdef _DEBUG
#undef THIS_FILE
static char THIS_FILE[] = __FILE__;
#define new DEBUG_NEW
#endif	// Debug

// ToDo: Remove deprecated support for VS2010 std::tr1
#if !defined(_MSC_VER) || (_MSC_VER < 1700)		// VS2010~
#define std::bind std::tr1::bind
#endif

CUPnPFinder::CUPnPFinder()
	: m_pDevices		( )
	, m_pServices		( )
	, m_bADSL			( false )
	, m_bADSLFailed 	( false )
	, m_bPortIsFree 	( true )
	, m_sLocalIP		( )
	, m_sExternalIP 	( )
	, m_bInited 		( false )
	, m_tLastEvent		( GetTickCount() )
	, m_bDisableWANIPSetup( false )
	, m_bDisableWANPPPSetup( false )
{
	m_callbacks->owner = this;
}

bool CUPnPFinder::Init()
{
	if ( ! m_bInited )
	{
		m_bDisableWANIPSetup  = Settings.Connection.SkipWANIPSetup;
		m_bDisableWANPPPSetup = Settings.Connection.SkipWANPPPSetup;
		m_pDeviceFinder = CreateFinderInstance();
		m_bInited = m_pDeviceFinder != nullptr;
	}

	return m_bInited;
}

CUPnPFinder::FinderPointer CUPnPFinder::CreateFinderInstance() noexcept
{
	FinderPointer pNewDeviceFinder;
	if ( FAILED( pNewDeviceFinder.CoCreateInstance( CLSID_UPnPDeviceFinder ) ) )
		theApp.Message( MSG_INFO, L"Plug'n'Play discovery is not supported by your system." );
		// Should we ask to disable auto-detection?

	return pNewDeviceFinder;
}

CUPnPFinder::~CUPnPFinder()
{
	StopAsyncFind();
	CQuickLock lock(m_callbacks->section);
	m_callbacks->owner = nullptr;
	m_pDevices.clear();
	m_pServices.clear();
}

// Helper function to check if UPnP Device Host service is healthy
// Note IsServiceHealthy() moved to Network

// Keep SEH around the COM boundary only. Cancellation may synchronously
// dispatch callbacks, so the discovery lock must already be released.
void CUPnPFinder::CancelFind(LONG handle) noexcept
{
	__try
	{
		m_pDeviceFinder->CancelAsyncFind(handle);
	}
	__except (EXCEPTION_EXECUTE_HANDLER)
	{
	}
}

static HRESULT CreateFind(IUPnPDeviceFinder* finder, BSTR type, IUPnPDeviceFinderCallback* callback, LONG* handle) noexcept
{
	__try
	{
		return finder->CreateAsyncFind(type, 0, callback, handle);
	}
	__except (EXCEPTION_EXECUTE_HANDLER)
	{
		return E_FAIL;
	}
}

static HRESULT StartFind(IUPnPDeviceFinder* finder, LONG handle) noexcept
{
	__try
	{
		return finder->StartAsyncFind(handle);
	}
	__except (EXCEPTION_EXECUTE_HANDLER)
	{
		return E_FAIL;
	}
}

void CUPnPFinder::FailDiscovery(std::uint64_t id)
{
	CQuickLock lock(m_discoverySection);
	if (m_discovery.Close(id))
		Network.OnMapFailed(m_discovery.port);
}

void CUPnPFinder::ProcessAsyncFind(BSTR bsSearchType, std::uint64_t id)
{
	CComPtr<IUPnPDeviceFinderCallback> callback = new CDeviceFinderCallback(m_callbacks, id);
	LONG handle = 0;
	if (FAILED(CreateFind(m_pDeviceFinder, bsSearchType, callback, &handle)))
	{
		FailDiscovery(id);
		return;
	}

	bool activated;
	{
		CQuickLock lock(m_discoverySection);
		activated = m_discovery.Activate(id, handle);
		if (activated)
			m_tLastEvent = GetTickCount();
	}
	if (!activated)
		CancelFind(handle);
	else if (FAILED(StartFind(m_pDeviceFinder, handle)))
		FailDiscovery(id);
}

void CUPnPFinder::StartDiscovery()
{
	StopAsyncFind();
	StartDiscovery(0);
}

void CUPnPFinder::StopAsyncFind()
{
	std::int32_t handle = 0;
	bool release;
	{
		CQuickLock lock(m_discoverySection);
		*m_mappedGeneration = 0;
		m_retryGeneration = 0;
		m_discovery.Close(m_discovery.generation);
		release = m_discovery.TakeClosedHandle(handle);
	}
	if (release)
		CancelFind(handle);
}

void CUPnPFinder::StartDiscovery(std::uint64_t retryGeneration)
{
	std::uint64_t id;
	{
		CQuickLock lock(m_discoverySection);
		const WORD port = Network.GetListenPort();
		if (!port || (retryGeneration && (retryGeneration != m_discovery.generation || port != m_discovery.port)))
			return;
		id = m_discovery.Begin(port, retryGeneration != 0);
	}
	if (!Init())
	{
		FailDiscovery(id);
		return;
	}

	{
		CQuickLock lock(m_callbacks->section);
		m_pDevices.clear();
		m_pWANIPService.Release();
		m_bADSL = m_bADSLFailed = false;
		m_bDisableWANIPSetup = Settings.Connection.SkipWANIPSetup;
		m_bDisableWANPPPSetup = Settings.Connection.SkipWANPPPSetup;
		m_bPortIsFree = true;
	}
	// Some gateways only expose WANConnectionDevice beneath the root device.
	ProcessAsyncFind(CComBSTR(retryGeneration ? L"urn:schemas-upnp-org:device:InternetGatewayDevice:1"
	                                          : L"urn:schemas-upnp-org:device:WANConnectionDevice:1"),
	                 id);
}

// Helper function for adding devices to the list
// This is called by the devicefinder callback object (DeviceAdded func)
void CUPnPFinder::AddDevice(DevicePointer device, bool bAddChilds, int nLevel)
{
	if ( nLevel > 10 )
	{
		ASSERT( false );
		return;
	}

	// We are going to add a device
	CComBSTR bsFriendlyName, bsUniqueName;

	m_tLastEvent = GetTickCount();
	HRESULT hr = device->get_FriendlyName( &bsFriendlyName );

	if ( FAILED( hr ) )
		return (void)UPnPMessage( hr );

	hr = device->get_UniqueDeviceName( &bsUniqueName );

	if ( FAILED( hr ) )
		return (void)UPnPMessage( hr );

	// Add the item at the end of the device list if not found
	std::vector< CAdapt< DevicePointer > >::iterator deviceSet
		= std::find_if( m_pDevices.begin(), m_pDevices.end(), FindDevice( bsUniqueName ) );

	if ( deviceSet == m_pDevices.end() )
	{
		m_pDevices.push_back( device );
		theApp.Message( MSG_DEBUG, L"Found UPnP device: %s (ChildLevel: %i, UID: %s)", bsFriendlyName, nLevel, bsUniqueName );
	}

	if ( ! bAddChilds )
		return;

	// Recursive add any child devices, see comment on StartDiscovery
	CComPtr< IUPnPDevices > pChildDevices;
	if ( SUCCEEDED( device->get_Children( &pChildDevices ) ) )
	{
		if ( ! pChildDevices )
			return;

		CComPtr< IUnknown > pIUnknown;
		if ( FAILED( hr = pChildDevices->get__NewEnum( &pIUnknown ) ) )
			return (void)UPnPMessage( hr );

		CComQIPtr< IEnumVARIANT > pEnumVar( pIUnknown );
		if ( ! pEnumVar )
			return (void)UPnPMessage( E_NOINTERFACE );

		CComVariant var;
		ULONG lFetch;
		hr = pEnumVar->Next( 1, &var, &lFetch );
		while ( hr == S_OK )
		{
			if ( lFetch == 1 )
			{
				CComQIPtr< IUPnPDevice > pChildDevice( V_DISPATCH( &var ) );
				if ( ! pChildDevice )
					return (void)UPnPMessage( E_NOINTERFACE );

				if ( SUCCEEDED( pChildDevice->get_FriendlyName( &bsFriendlyName ) ) &&
					 SUCCEEDED( pChildDevice->get_UniqueDeviceName( &bsUniqueName ) ) )
					AddDevice( pChildDevice, true, nLevel + 1 );
			}

			hr = pEnumVar->Next( 1, &var, &lFetch );
		};
	}
}

// Helper function for removing device from the list
// This is called by the devicefinder callback object (DeviceRemoved func)
void CUPnPFinder::RemoveDevice(CComBSTR bsUDN)
{
	theApp.Message( MSG_DEBUG, L"Finder asked to remove: %s", bsUDN );

	std::vector< CAdapt< DevicePointer > >::iterator device
		= std::find_if( m_pDevices.begin(), m_pDevices.end(), FindDevice( bsUDN ) );

	if ( device != m_pDevices.end() )
	{
		theApp.Message( MSG_DEBUG, L"Device removed: %s", bsUDN );
		m_pDevices.erase( device );
	}
}

void CUPnPFinder::OnSearchComplete(std::uint64_t id, LONG handle)
{
	PortMappingDiscovery attempt;
	{
		CQuickLock lock(m_discoverySection);
		if (!m_discovery.Matches(id, handle, Network.GetListenPort()) || m_discovery.processing)
			return;
		m_discovery.processing = true;
		attempt = m_discovery;
	}

	const auto devices = m_pDevices;
	for (const auto& device : devices)
	{
		GetDeviceServices(device);
		StartPortMapping(attempt);
		if (!IsCurrentDiscovery(id, handle))
			return;
	}
	if (!m_bPortIsFree)
	{
		CString strMessage;
		LoadString(strMessage, IDS_NETWORK_UPNP_FAILED);
		theApp.Message(MSG_WARNING, L"%s", (LPCTSTR)strMessage);
	}
	// Finding a device is not evidence that either mapping succeeded.
	// Retry from the network worker, outside the COM callback.
	CQuickLock lock(m_discoverySection);
	if (m_discovery.Close(id))
	{
		if (m_discovery.retry)
			Network.OnMapFailed(m_discovery.port);
		else
			m_retryGeneration = m_discovery.generation;
	}
}

// Function to populate the service list for the device
HRESULT	CUPnPFinder::GetDeviceServices(DevicePointer pDevice)
{
	if ( ! pDevice )
		return E_POINTER;

	HRESULT hr = S_OK;

	m_pServices.clear();
	CComPtr< IUPnPServices > pServices;
	if ( FAILED( hr = pDevice->get_Services( &pServices ) ) )
		return UPnPMessage( hr ), hr;

	LONG nCount = 0;
	if ( FAILED( hr = pServices->get_Count( &nCount ) ) )
		return UPnPMessage( hr ), hr;

	if ( nCount == 0 )
	{
		// Should we ask a user to disable auto-detection?
		theApp.Message( MSG_INFO, L"Found no services for the current UPnP device." );
		return hr;
	}

	// We have to get a IEnumUnknown pointer
	CComPtr< IUnknown > pIUnknown;
	if ( FAILED( hr = pServices->get__NewEnum( &pIUnknown ) ) )
		return UPnPMessage( hr ), hr;

	CComQIPtr< IEnumUnknown > pEU( pIUnknown );
	if ( ! pEU )
		return UPnPMessage( E_NOINTERFACE ), E_NOINTERFACE;

	hr = SaveServices( pEU, nCount );

	return hr;
}

// Saves services from enumeration to member m_pServices
HRESULT CUPnPFinder::SaveServices(CComPtr< IEnumUnknown > pEU, const LONG nTotalItems)
{
	HRESULT hr = S_OK;
	CComBSTR bsServiceId;

	for ( LONG nIndex = 0; nIndex < nTotalItems; nIndex++ )
	{
		CComPtr< IUnknown > punkService;
		hr = pEU->Next( 1, &punkService, NULL );
		if ( FAILED( hr ) )
		{
			// Happens with MS ICS sometimes when the device is disconnected, reboot fixes that
			theApp.Message( MSG_ERROR, L"Traversing the service list of UPnP device failed." );
			return UPnPMessage( hr ), hr;
		}

		// Get a IUPnPService pointer to the service just got
		CComQIPtr< IUPnPService > pService( punkService );
		if ( ! pService )
			return UPnPMessage( E_NOINTERFACE ), E_NOINTERFACE;

		if ( FAILED( hr = pService->get_Id( &bsServiceId ) ) )
			return UPnPMessage( hr ), hr;

		theApp.Message( MSG_DEBUG, L"Found UPnP service: %s", bsServiceId );
		m_pServices.push_back( pService );
		bsServiceId.Empty();
	}

	return hr;
}

HRESULT CUPnPFinder::MapPort(const ServicePointer& service, const PortMappingDiscovery& attempt)
{
	CComBSTR bsServiceId;

	HRESULT hr = service->get_Id( &bsServiceId );
	if ( FAILED( hr ) )
		return UPnPMessage( hr );

	CString strServiceId( bsServiceId );

	if ( m_bADSL )	// Not a very reliable way to detect ADSL, since WANEthLinkC* is optional
	{
		if ( Network.m_bUPnPPortsForwarded == TRI_TRUE )		// Another physical device or the setup was ran again manually
		{
			// Reset settings and recheck ( is there a better solution? )
			Settings.Connection.SkipWANIPSetup  = false;
			Settings.Connection.SkipWANPPPSetup = false;
			m_bADSL = false;
			m_bADSLFailed = false;
		}
		else if ( ! m_bADSLFailed )
		{
			theApp.Message( MSG_DEBUG, L"WANEthLinkC service detected. Disabling WANIPConn setup..." );
			Settings.Connection.SkipWANIPSetup  = true;
			Settings.Connection.SkipWANPPPSetup = false;
		}
	}

	// ADSL routers have WANEthernetLinkConfig and WANPPPConnection services.
	// They may have WANIPConnection service too. Seems the right way to forward
	// ports is to use WANPPPConnection. If we hadn't skipped WANIPConnection,
	// some routers could remove the previously forwarded ports as if WANIPConnection
	// and WANPPPConnection are mutually exclusive.
	// The problem is that it's unclear if the order of services is always the same, but looks like it is.
	// WANEthernetLinkConfig is not a good criterion to detect an ADSL device.
	// Thus, first skip WANIPConnection service and if we fail afterwards, try to use it as a last resort.
	if ( ! m_bADSL )
	{
		m_bADSL = !( strServiceId.Find( L"urn:upnp-org:serviceId:WANEthLinkC" ) == -1 ) ||
				  !( strServiceId.Find( L"urn:upnp-org:serviceId:WANDSLLinkC" ) == -1 );
	}

	bool bPPP = !( strServiceId.Find( L"urn:upnp-org:serviceId:WANPPPConn" ) == -1 );
	bool bIP  = !( strServiceId.Find( L"urn:upnp-org:serviceId:WANIPConn" ) == -1 );

	if ( bIP ) m_pWANIPService = service;

	if ( ( Settings.Connection.SkipWANPPPSetup || m_bDisableWANPPPSetup ) && bPPP ||
		 ( Settings.Connection.SkipWANIPSetup || m_bDisableWANIPSetup ) && bIP ||
		 ! bPPP && ! bIP )
		return S_OK;

	// For ICS we can query variables, for router devices we need to use
	// actions to get the ConnectionStatus state variable; recommended to use actions
	// "GetStatusInfo" returns state variables:
	//		|ConnectionStatus|LastConnectionError|Uptime|

	CString strResult;
	hr = InvokeAction( service, L"GetStatusInfo", NULL, strResult );

	if ( strResult.IsEmpty() )
		return hr;

	theApp.Message( MSG_DEBUG, L"Got status info from the service %s: %s", (LPCTSTR)strServiceId, (LPCTSTR)strResult );

	if ( _tcsistr( strResult, L"|VT_BSTR=Connected|" ) != NULL )
	{
		// Add a callback to detect device status changes
		// ??? How it will work if two devices are active ???

		CComPtr<IUPnPServiceCallback> callback = new CServiceCallback(m_mappedGeneration, attempt.generation);
		hr = service->AddCallback(callback);
		if ( FAILED( hr ) )
			UPnPMessage( hr );
		else
			theApp.Message( MSG_DEBUG, L"Callback added for the service %s", (LPCTSTR)strServiceId );

		// Delete old and add new port mappings
		m_sLocalIP = GetLocalRoutableIP( service );
		if ( ! m_sLocalIP.IsEmpty() )
		{
			CreatePortMappings(service, attempt);
			//	Network.m_bUPnPDeviceConnected = TRI_TRUE;
		}
	}
	else if ( _tcsistr( strResult, L"|VT_BSTR=Disconnected|" ) != NULL && m_bADSL && bPPP )
	{
		theApp.Message( MSG_DEBUG, L"Disconnected PPP service in ADSL device..." );
		Settings.Connection.SkipWANIPSetup  = false;
		Settings.Connection.SkipWANPPPSetup = true;
		m_bADSLFailed = true;
	}
	else if ( _tcsistr( strResult, L"|VT_BSTR=Disconnected|" ) != NULL && m_bADSL && bIP )
	{
		theApp.Message( MSG_DEBUG, L"Disconnected IP service in ADSL device..." );
		Settings.Connection.SkipWANIPSetup  = true;
		Settings.Connection.SkipWANPPPSetup = false;
		m_bADSLFailed = true;
	}
	return S_OK;
}

void CUPnPFinder::StartPortMapping(const PortMappingDiscovery& attempt)
{
	for (const auto& service : m_pServices)
	{
		if (!IsCurrentDiscovery(attempt.generation, attempt.handle))
			return;
		MapPort(service, attempt);
	}
	if (!IsCurrentDiscovery(attempt.generation, attempt.handle))
		return;
	if ( m_bADSL && ! Settings.Connection.SkipWANIPSetup &&
		( Network.m_bUPnPPortsForwarded == TRI_UNKNOWN || m_bADSLFailed ) && m_pWANIPService != NULL )
	{
		m_bADSLFailed = true;
		theApp.Message( MSG_DEBUG, L"Configuration failed or it wasn't an ADSL device. Retrying with WANIPConn setup..." );
		m_bDisableWANIPSetup = false;
		m_bDisableWANPPPSetup = true;
		MapPort(m_pWANIPService, attempt);
	}
}

void CUPnPFinder::DeletePorts()
{
	if ( ! m_bInited )
		return;
	// Drain in-flight callbacks before copying their COM references. Do not
	// hold the callback lock during router I/O.
	decltype(m_pServices) services;
	{
		CQuickLock lock(m_callbacks->section);
		services = m_pServices;
	}
	for (const auto& service : services)
		DeleteExistingPortMappings(service);
}

bool CUPnPFinder::HasActiveDiscovery()
{
	CQuickLock lock(m_discoverySection);
	return m_discovery.active || m_retryGeneration != 0;
}

bool CUPnPFinder::IsAsyncFindRunning()
{
	std::int32_t handle = 0;
	bool release;
	std::uint64_t retry;
	{
		CQuickLock lock(m_discoverySection);
		retry = m_retryGeneration;
		m_retryGeneration = 0;
		if (m_discovery.active)
		{
			if (GetTickCount() - m_tLastEvent.load() <= Settings.Connection.UPnPTimeout)
				return true;
			m_discovery.Close(m_discovery.generation);
			Network.OnMapFailed(m_discovery.port);
		}
		release = m_discovery.TakeClosedHandle(handle);
	}
	if (release)
		CancelFind(handle);
	if (retry)
		StartDiscovery(retry);
	return HasActiveDiscovery();
}

// Finds a local IP address routable from UPnP device
CString CUPnPFinder::GetLocalRoutableIP(ServicePointer pService)
{
	CString strExternalIP;
	HRESULT hr = InvokeAction( pService, L"GetExternalIPAddress", NULL, strExternalIP );
	int nEqualPos = strExternalIP.Find( L'=' );
	strExternalIP = strExternalIP.Mid( nEqualPos + 1 ).Trim( '|' );

	if ( FAILED( hr ) || strExternalIP.IsEmpty() )
		return CString();

	DWORD nInterfaceIndex = 0;
	DWORD ip = inet_addr( (LPCSTR)CT2A( (LPCTSTR)strExternalIP ) );

	// Get the interface through which the UPnP device has a route
	HRESULT hrRes = GetBestInterface( ip, &nInterfaceIndex );

	if ( ip == INADDR_NONE || hrRes != NO_ERROR )
		return CString();

	MIB_IFROW ifRow = {};
	ifRow.dwIndex = nInterfaceIndex;
	hrRes = GetIfEntry( &ifRow );

	if ( hrRes != NO_ERROR )
		return CString();

	// Take an IP address table
	char mib[ sizeof(MIB_IPADDRTABLE) + 32 * sizeof(MIB_IPADDRROW) ];
	ULONG nSize = sizeof(mib);
	PMIB_IPADDRTABLE ipAddr = (PMIB_IPADDRTABLE)mib;

	hrRes = GetIpAddrTable( ipAddr, &nSize, FALSE );

	if ( hrRes != NO_ERROR )
		return CString();

	DWORD nCount = ipAddr->dwNumEntries;
	CString strLocalIP;

	// Look for IP associated with the interface in the address table
	// Loopback addresses are functional for ICS? (at least Windows maps them fine)
	for ( DWORD nIf = 0; nIf < nCount; nIf++ )
	{
		if ( ipAddr->table[ nIf ].dwIndex == nInterfaceIndex )
		{
			strLocalIP = inet_ntoa( *(IN_ADDR*)&ipAddr->table[ nIf ].dwAddr );
			break;
		}
	}

	if ( ! strLocalIP.IsEmpty() && ! strExternalIP.IsEmpty() )
	{
		theApp.Message( MSG_INFO, L"UPnP route: %s->%s", (LPCTSTR)strLocalIP, (LPCTSTR)strExternalIP );
		Network.AcquireLocalAddress( strExternalIP );
	}

	return strLocalIP;
}

// Clean up entries created by this finder, even when a router reports
// an unexpected internal port or client. Other applications' entries remain.
void CUPnPFinder::DeleteExistingPortMappings(ServicePointer service)
{
	if (m_sMappingOwner.IsEmpty())
		return;

	const CString ownerField = L"VT_BSTR=" + m_sMappingOwner;
	for (USHORT index = 0; index <= 30;)
	{
		CString lookup, result;
		lookup.Format(L"|VT_UI2=%hu|", index);
		if (FAILED(InvokeAction(service, L"GetGenericPortMappingEntry", lookup, result)) || result.IsEmpty())
			break;

		CStringArray fields;
		Split(result, L'|', fields);
		if (fields.GetSize() == 8 && fields[6] == ownerField &&
		    fields[0].Left(8) == L"VT_BSTR=" && fields[1].Left(7) == L"VT_UI2=" &&
		    (fields[2] == L"VT_BSTR=TCP" || fields[2] == L"VT_BSTR=UDP"))
		{
			const CString key = L"|" + fields[0] + L"|" + fields[1] + L"|" + fields[2] + L"|";
			result.Empty();
			if (SUCCEEDED(InvokeAction(service, L"DeletePortMapping", key, result)))
				continue; // The following mapping now has the same index.
		}
		++index;
	}
}

void CUPnPFinder::CreatePortMappings(ServicePointer service, const PortMappingDiscovery& attempt)
{
	const WORD port = attempt.port;
	// A foreign entry on one gateway must not prevent trying other services.
	if (m_sLocalIP.IsEmpty() || m_sMappingOwner.IsEmpty())
		return;

	WCHAR host[MAX_COMPUTERNAME_LENGTH + 1] = {};
	DWORD hostLength = _countof(host);
	GetComputerName(host, &hostLength);
	const CString ownerField = L"VT_BSTR=" + m_sMappingOwner;

	const auto makeKey = [port](PortMappingProtocol protocol)
	{
		CString key;
		key.Format(L"|VT_BSTR=|VT_UI2=%hu|VT_BSTR=%s|", port, protocol == PortMappingProtocol::Udp ? L"UDP" : L"TCP");
		return key;
	};
	const auto read = [&](const CString& key, CStringArray& fields)
	{
		CString result;
		const HRESULT hr = InvokeAction(service, L"GetSpecificPortMappingEntry", key, result);
		if (SUCCEEDED(hr))
			Split(result, L'|', fields);
		return hr;
	};
	const auto matches = [&](const CStringArray& fields)
	{
		if (fields.GetSize() != 5 || fields[0].Left(7) != L"VT_UI2=" || fields[1].Left(8) != L"VT_BSTR=")
			return false;
		const CString client = fields[1].Mid(8);
		return PortMappingEndpointMatches(port, _ttoi(fields[0].Mid(7)),
		                                  client == m_sLocalIP || (*host && client.CompareNoCase(host) == 0),
		                                  fields[2].CompareNoCase(L"VT_BOOL=True") == 0 || fields[2] == L"VT_BOOL=1");
	};

	const auto remove = [&](PortMappingProtocol protocol)
	{
		const CString key = makeKey(protocol);
		CStringArray fields;
		if (SUCCEEDED(read(key, fields)) && fields.GetSize() == 5 && fields[3] == ownerField)
		{
			CString result;
			const HRESULT hr = InvokeAction(service, L"DeletePortMapping", key, result);
			if (FAILED(hr))
				UPnPMessage(hr);
		}
	};
	const auto map = [&](PortMappingProtocol protocol) -> PortMappingStep
	{
		const CString key = makeKey(protocol);
		CStringArray fields;
		HRESULT found = read(key, fields);
		if (SUCCEEDED(found))
		{
			if (matches(fields))
				return { true, false };
			if (fields.GetSize() != 5 || fields[3] != ownerField)
			{
				m_bPortIsFree = false;
				return { false, false };
			}

			remove(protocol);
			fields.RemoveAll();
			found = read(key, fields);
		}

		// 714 is NoSuchEntryInArray. An inconclusive read must not overwrite
		// an existing mapping owned by another application.
		const HRESULT notFound = UPNP_E_ACTION_SPECIFIC_BASE + (714 - FAULT_ACTION_SPECIFIC_BASE);
		if (found != notFound)
			return { false, false };

		CString targets, result;
		targets.Format(L"VT_UI2=%hu|VT_BSTR=%s|VT_BOOL=True|%s|VT_UI4=0|",
		               port, m_sLocalIP.GetString(), ownerField.GetString());
		const HRESULT added = InvokeAction(service, L"AddPortMapping", key + targets, result);
		if (FAILED(added))
		{
			UPnPMessage(added);
			return { false, false };
		}
		fields.RemoveAll();
		return { SUCCEEDED(read(key, fields)) && matches(fields), true };
	};

	const auto verify = [&](PortMappingProtocol protocol)
	{
		CStringArray fields;
		return SUCCEEDED(read(makeKey(protocol), fields)) && matches(fields);
	};

	// Some routers overwrite a TCP rule when UDP is added afterwards.
	const auto current = [&]
	{ return IsCurrentDiscovery(attempt.generation, attempt.handle); };
	TryPortMappingPair(PortMappingProtocol::Udp, map, remove, current, verify, [&]
	                   {
		CQuickLock lock(m_discoverySection);
		if (!m_discovery.Matches(attempt.generation, attempt.handle, Network.GetListenPort()))
			return false;
		m_discovery.Close(attempt.generation);
		if (!Network.OnMapSuccess(port))
			return false;
		*m_mappedGeneration = attempt.generation;
		return true; });
}

// Invoke the action for the selected service.
// OUT arguments or return value is packed in strResult.
HRESULT CUPnPFinder::InvokeAction(ServicePointer pService,
	CComBSTR action, LPCTSTR pszInArgString, CString& strResult)
{
	if ( ! pService || ! action )
		return E_POINTER;

	m_tLastEvent = GetTickCount();
	CString strInArgs;
	strInArgs.SetString( pszInArgString ? pszInArgString : L"" );

	HRESULT hr = S_OK;

	CComVariant	vaActionArgs, vaArray, vaOutArgs, vaRet;
	VARIANT**  ppVars = NULL;
	SAFEARRAY* psaArgs = NULL;
	LONG nPos = 0;

	INT_PTR nArgs = CreateVarFromString( strInArgs, &ppVars );
	if ( nArgs < 0 ) return E_FAIL;

	hr = CreateSafeArray( VT_VARIANT, (ULONG)nArgs, &psaArgs );
	if ( FAILED( hr ) ) return hr;

	vaArray.vt = VT_VARIANT | VT_ARRAY | VT_BYREF;
	vaArray.pparray = &psaArgs;

	vaActionArgs.vt = VT_VARIANT | VT_BYREF;
	vaActionArgs.pvarVal = &vaArray;

	vaArray.pparray = &psaArgs;

	for ( INT_PTR nArg = 0; nArg < nArgs; nArg++ )
	{
		nPos = nArg + 1;
		hr = SafeArrayPutElement( psaArgs, &nPos, ppVars[ nArg ] );
		if ( FAILED( hr ) ) return hr;
	}

	hr = pService->InvokeAction( action, vaActionArgs, &vaOutArgs, &vaRet );

	if ( SUCCEEDED( hr ) )
	{
		// In connection services return value is empty when OUT arguments are returned
		if ( vaRet.vt != VT_EMPTY )
		{
			bool bInvalid = false;

			if ( vaRet.vt == VT_BSTR )
				strResult = L"|VT_BSTR=";
			else if ( vaRet.vt == VT_UI2 )
				strResult = L"|VT_UI2=";
			else if ( vaRet.vt == VT_UI4 )
				strResult = L"|VT_UI4=";
			else if ( vaRet.vt == VT_BOOL )
				strResult = L"|VT_BOOL=";
			else
				bInvalid = true;

			if ( ! bInvalid )
			{
				hr = VariantChangeType( &vaRet, &vaRet, VARIANT_ALPHABOOL, VT_BSTR );
				if ( SUCCEEDED( hr ) )
				{
					CString str( vaRet.bstrVal );
					strResult += str;
					strResult.AppendChar( L'|' );
				}
				else
					strResult.Empty();
			}
		}
		else
			GetStringFromOutArgs( &vaOutArgs, strResult );
	}

	if ( ppVars != NULL ) DestroyVars( nArgs, &ppVars );
	if ( psaArgs != NULL ) SafeArrayDestroy( psaArgs );

	return hr;
}

// Creates a SafeArray
// vt--VariantType, nArgs--Number of Arguments, ppsa--Created safearray
HRESULT CUPnPFinder::CreateSafeArray(const VARTYPE vt, const ULONG nArgs, SAFEARRAY** ppsa)
{
	SAFEARRAYBOUND aDim[ 1 ];

	if ( nArgs == 0 )
	{
		aDim[ 0 ].lLbound = 0;
		aDim[ 0 ].cElements = 0;
	}
	else
	{
		aDim[ 0 ].lLbound = 1;
		aDim[ 0 ].cElements = nArgs;
	}

	*ppsa = SafeArrayCreate( vt, 1, aDim );

	if ( NULL == *ppsa ) return E_OUTOFMEMORY;
	return S_OK;
}

// Creates argument variants from the string
// The string format is "|variant_type1=value1|variant_type2=value2|"
// The most common types used for UPnP values are: VT_BSTR, VT_UI2, VT_UI4, VT_BOOL
// Returns: Number of arguments, or -1 if invalid string/values.
//
INT_PTR CUPnPFinder::CreateVarFromString(const CString& strArgs, VARIANT*** pppVars)
{
	if ( strArgs.IsEmpty() )
	{
		*pppVars = NULL;
		return 0;
	}

	CStringArray oTokens;
	CString strToken, strType, strValue;
	BOOL bInvalid = FALSE;

	Split( strArgs, L'|', oTokens );

	INT_PTR nArgs = oTokens.GetCount();
	*pppVars = new VARIANT* [ nArgs ]();

	for ( INT_PTR nArg = 0; nArg < nArgs; nArg++ )
	{
		strToken = oTokens.GetAt( nArg );
		int nEqualPos = strToken.Find( L'=' );

		// Malformatted string test
		if ( nEqualPos == -1 ) { bInvalid = TRUE; break; }

		strType.SetString( strToken.Left( nEqualPos ).Trim() );
		strValue.SetString( strToken.Mid( nEqualPos + 1 ).Trim() );

		(*pppVars)[ nArg ] = new VARIANT;
		VariantInit( (*pppVars)[ nArg ] );

		// Assign value
		if ( strType == L"VT_BSTR" )
		{
			(*pppVars)[ nArg ]->vt = VT_BSTR;
			(*pppVars)[ nArg ]->bstrVal = CComBSTR( strValue ).Detach();
		}
		else if ( strType == L"VT_UI2" )
		{
			USHORT nValue = 0;
			bInvalid = _stscanf( strValue, L"%hu", &nValue ) != 1;
			if ( bInvalid ) break;

			(*pppVars)[ nArg ]->vt = VT_UI2;
			(*pppVars)[ nArg ]->uiVal = nValue;
		}
		else if ( strType == L"VT_UI4" )
		{
			ULONG nValue = 0;
			bInvalid = _stscanf( strValue, L"%lu", &nValue ) != 1;
			if ( bInvalid ) break;

			(*pppVars)[ nArg ]->vt = VT_UI4;
			(*pppVars)[ nArg ]->ulVal = nValue;
		}
		else if ( strType == L"VT_BOOL" )
		{
			VARIANT_BOOL va = 1;
			if ( strValue.CompareNoCase( L"true" ) == 0 )
				va = VARIANT_TRUE;
			else if ( strValue.CompareNoCase( L"false" ) == 0 )
				va = VARIANT_FALSE;
			else
				bInvalid = TRUE;
			if ( bInvalid ) break;

			(*pppVars)[ nArg ]->vt = VT_BOOL;
			(*pppVars)[ nArg ]->boolVal = va;
		}
		else
		{
			bInvalid = TRUE;	// No other types are supported
			break;
		}
	}

	if ( bInvalid )		// Cleanup if invalid
	{
		DestroyVars( nArgs, pppVars );
		return -1;
	}
	return nArgs;
}

// Creates a string in format "|variant_type1=value1|variant_type2=value2|"
// from OUT variant returned by service.
// Returns: Number of arguments, or -1 if not applicable.
//
INT_PTR	CUPnPFinder::GetStringFromOutArgs(const VARIANT* pvaOutArgs, CString& strArgs)
{
	LONG nLBound = 0L, nUBound = 0L;
	HRESULT hr = GetSafeArrayBounds( pvaOutArgs->parray, &nLBound, &nUBound );
	bool bInvalid = FAILED( hr );
	CString strResult, strToken;

	if ( ! bInvalid )	// We have got the bounds of the arguments
	{
		CComVariant vaOutElement;
		strResult = '|';

		for ( LONG nIndex = nLBound; nIndex <= nUBound && ! bInvalid; ++nIndex )
		{
			vaOutElement.Clear();
			hr = GetVariantElement( pvaOutArgs->parray, nIndex, &vaOutElement );

			if ( SUCCEEDED( hr ) )
			{
				if ( vaOutElement.vt == VT_BSTR )
					strToken = L"VT_BSTR=";
				else if ( vaOutElement.vt == VT_UI2 )
					strToken = L"VT_UI2=";
				else if ( vaOutElement.vt == VT_UI4 )
					strToken = L"VT_UI4=";
				else if ( vaOutElement.vt == VT_BOOL )
					strToken = L"VT_BOOL=";
				else
				{
					bInvalid = true;
					break;
				}

				hr = VariantChangeType( &vaOutElement, &vaOutElement, VARIANT_ALPHABOOL, VT_BSTR );
				if ( SUCCEEDED( hr ) )
				{
					CString str( vaOutElement.bstrVal );
					strToken += str;
					strToken += L"|";
					strResult += strToken;
				}
				else
					bInvalid = true;
			}
			else
				bInvalid = true;
		} // For loop
	}

	if ( bInvalid || nLBound > nUBound ) return -1;

	strArgs = strResult;
	return nUBound - nLBound + 1;
}

// Get SafeArray bounds
HRESULT CUPnPFinder::GetSafeArrayBounds(SAFEARRAY* psa, LONG* pLBound, LONG* pUBound)
{
	ASSERT( psa != NULL );

	HRESULT hr = SafeArrayGetLBound( psa, 1, pLBound );
	if ( FAILED( hr ) )
		return hr;

	return SafeArrayGetUBound( psa, 1, pUBound );
}

// Get Variant Element
// psa--SafeArray; nPosition--Position in the array; pvar--Variant Element being set
HRESULT CUPnPFinder::GetVariantElement(SAFEARRAY* psa, LONG pos, VARIANT* pvar)
{
	ASSERT( psa != NULL );

	return SafeArrayGetElement( psa, &pos, pvar );
}


// Destroys argument variants
void CUPnPFinder::DestroyVars(const INT_PTR nCount, VARIANT*** pppVars)
{
	VARIANT* pVar = NULL;

	ASSERT( pppVars && *pppVars );

	if ( nCount == 0 ) return;

	for ( INT_PTR nArg = 0; nArg < nCount; nArg++ )
	{
		pVar = (*pppVars)[ nArg ];
		if ( pVar != NULL )
		{
			VariantClear( pVar );
			delete pVar;
			pVar = NULL;
		}
	}

	delete [] *pppVars;
	*pppVars = NULL;
}


///////////////////////////////////////////////////////////////////
//	CDeviceFinderCallback
//

bool CUPnPFinder::IsCurrentDiscovery(std::uint64_t id, LONG handle)
{
	CQuickLock lock(m_discoverySection);
	return m_discovery.Matches(id, handle, Network.GetListenPort());
}

HRESULT CDeviceFinderCallback::DeviceAdded(LONG nFindData, IUPnPDevice* pDevice)
{
	CQuickLock lock(m_context->section);
	auto* owner = m_context->owner;
	if (owner && owner->IsCurrentDiscovery(m_generation, nFindData))
		owner->AddDevice(pDevice, true);
	return S_OK;
}

HRESULT CDeviceFinderCallback::DeviceRemoved(LONG nFindData, BSTR bsUDN)
{
	CQuickLock lock(m_context->section);
	auto* owner = m_context->owner;
	if (owner && owner->IsCurrentDiscovery(m_generation, nFindData))
		owner->RemoveDevice(bsUDN);
	return S_OK;
}

HRESULT CDeviceFinderCallback::SearchComplete(LONG nFindData)
{
	CQuickLock lock(m_context->section);
	if (m_context->owner)
		m_context->owner->OnSearchComplete(m_generation, nFindData);
	return S_OK;
}


////////////////////////////////////////////////////////////////////////////////
//	CServiceCallback

//! Called when the state variable is changed
//! \arg pus				COM interface pointer of the service;
//! \arg pszStateVarName	State Variable Name;
//! \arg varValue			State Variable Value
HRESULT CServiceCallback::StateVariableChanged(IUPnPService* pService, LPCWSTR pszStateVarName, VARIANT varValue)
{
	CComBSTR bsServiceId;
	if (m_mapped->load() != m_generation)
		return S_OK;

	HRESULT hr = pService->get_Id( &bsServiceId );
	if ( FAILED( hr ) )
		return CUPnPFinder::UPnPMessage( hr );
	hr = VariantChangeType( &varValue, &varValue, VARIANT_ALPHABOOL, VT_BSTR );
	if ( FAILED( hr ) )
		return CUPnPFinder::UPnPMessage( hr );

	CString strValue( varValue.bstrVal );

	// Re-examine state variable change only when discovery was finished
	// We are not interested in the initial values; we will request them explicitly
	if (m_mapped->load() == m_generation)
	{
		if ( _wcsicmp( pszStateVarName, L"ExternalIPAddress" ) == 0 )
			Network.AcquireLocalAddress( strValue.Trim() );
	//	else if ( _wcsicmp( pszStateVarName, L"ConnectionStatus" ) == 0 )
	//	{
	//		Network.m_bUPnPDeviceConnected =
	//			strValue.CompareNoCase( L"Disconnected" ) == 0 ? TRI_FALSE :
	//			( strValue.CompareNoCase( L"Connected" ) == 0 ) ? TRI_TRUE : TRI_UNKNOWN;
	//	}
	}

	theApp.Message( MSG_DEBUG, L"UPnP device state variable %s changed to %s in %s",
		pszStateVarName, strValue.IsEmpty() ? L"NULL" : strValue.GetString(), bsServiceId.m_str );

	return hr;
}

//! Called when the service dies
HRESULT CServiceCallback::ServiceInstanceDied(IUPnPService* pService)
{
	CComBSTR bsServiceId;

	HRESULT hr = pService->get_Id( &bsServiceId );
	if ( SUCCEEDED( hr ) )
	{
		theApp.Message( MSG_ERROR, L"UPnP service %s died.", bsServiceId );
		return hr;
	}

	return CUPnPFinder::UPnPMessage( hr );
}


////////////////////////////////////////////////////////////////////////////////
// Print the appropriate UPnP error text

CString CUPnPFinder::translateUPnPResult(HRESULT hr)
{
	if ( hr >= UPNP_E_ACTION_SPECIFIC_BASE && hr <= UPNP_E_ACTION_SPECIFIC_MAX )
	{
		CString strResult;
		strResult.Format( L"Non-Standard Device Error: %i",
			( hr - UPNP_E_ACTION_SPECIFIC_BASE ) + FAULT_ACTION_SPECIFIC_BASE );
		return strResult;
	}

	static std::map<HRESULT, std::string> messages;
	if ( messages.empty() )
	{
		messages[ 0 ] = "";
		messages[ UPNP_E_ROOT_ELEMENT_EXPECTED ] =		"Root Element Expected";
		messages[ UPNP_E_DEVICE_ELEMENT_EXPECTED ] =	"Device Element Expected";
		messages[ UPNP_E_SERVICE_ELEMENT_EXPECTED ] =	"Service Element Expected";
		messages[ UPNP_E_SERVICE_NODE_INCOMPLETE ] =	"Service Node Incomplete";
		messages[ UPNP_E_DEVICE_NODE_INCOMPLETE ] = 	"Device Node Incomplete";
		messages[ UPNP_E_ICON_ELEMENT_EXPECTED ] =		"Icon Element Expected";
		messages[ UPNP_E_ICON_NODE_INCOMPLETE ] =		"Icon Node Incomplete";
		messages[ UPNP_E_INVALID_ACTION ] = 			"Invalid Action";
		messages[ UPNP_E_INVALID_ARGUMENTS ] =			"Invalid Arguments";
		messages[ UPNP_E_OUT_OF_SYNC ] =				"Out of Sync";
		messages[ UPNP_E_ACTION_REQUEST_FAILED ] =		"Action Request Failed";
		messages[ UPNP_E_TRANSPORT_ERROR ] =			"Transport Error";
		messages[ UPNP_E_VARIABLE_VALUE_UNKNOWN ] = 	"Variable Value Unknown";
		messages[ UPNP_E_INVALID_VARIABLE ] =			"Invalid Variable";
		messages[ UPNP_E_DEVICE_ERROR ] =				"Device Error";
		messages[ UPNP_E_PROTOCOL_ERROR ] = 			"Protocol Error";
		messages[ UPNP_E_ERROR_PROCESSING_RESPONSE ] =	"Error Processing Response";
		messages[ UPNP_E_DEVICE_TIMEOUT ] = 			"Device Timeout";
		messages[ UPNP_E_INVALID_DOCUMENT ] =			"Invalid Document";
		messages[ UPNP_E_EVENT_SUBSCRIPTION_FAILED ] =	"Event Subscription Failed";
		messages[ E_FAIL ] =							"Generic failure";
	}

	return CString( messages[ hr ].c_str() );
}

HRESULT CUPnPFinder::UPnPMessage(HRESULT hr)
{
	CString strError = translateUPnPResult( hr );
	if ( ! strError.IsEmpty() )
		theApp.Message( MSG_DEBUG, L"upnp: " + strError );
	return hr;
}
