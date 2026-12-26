//
// UPnPFinder.h
//
// This file is part of Envy (getenvy.com) © 2016-2018
// Portions copyright Shareaza 2002-2007 and PeerProject 2008-2014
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

#pragma once

#include "UPnP.h"
#include "PortMappingConnectPolicy.h"
#include <atomic>
#include <memory>

class CUPnPFinder;
struct FinderCallbackContext
{
	CCriticalSection section;
	CUPnPFinder* owner = nullptr;
};


class CUPnPFinder : public CUPnP
{
public:
	CUPnPFinder();
	virtual ~CUPnPFinder();

public:
	virtual void DeletePorts();
	virtual void StartDiscovery();
	virtual void StopAsyncFind();
	virtual bool IsAsyncFindRunning();

	typedef CComPtr< IUPnPDeviceFinder > FinderPointer;
	typedef CComPtr< IUPnPDevice > DevicePointer;
	typedef CComPtr< IUPnPService > ServicePointer;

	void StartDiscovery(std::uint64_t retryGeneration);
	void AddDevice(DevicePointer pDevice, bool bAddChilds, int nLevel = 0);
	void RemoveDevice(CComBSTR bsUDN);
	void OnSearchComplete(std::uint64_t id, LONG handle);
	bool IsCurrentDiscovery(std::uint64_t id, LONG handle);
	bool HasActiveDiscovery();

	static CString translateUPnPResult(HRESULT hr);
	static HRESULT UPnPMessage(HRESULT hr);

private:
	bool Init();

	static FinderPointer CreateFinderInstance() noexcept;

	struct FindDevice
	{
		typedef DevicePointer argument_type;
		typedef bool result_type;

		FindDevice(const CComBSTR& udn) : m_udn( udn ) {}
		result_type operator()(argument_type device) const
		{
			CComBSTR deviceName;
			HRESULT hr = device->get_UniqueDeviceName( &deviceName );

			if ( FAILED( hr ) )
				return UPnPMessage( hr ), false;

			return wcscmp( deviceName.m_str, m_udn ) == 0;
		}
		CComBSTR m_udn;
	};

	void ProcessAsyncFind(BSTR bsSearchType, std::uint64_t id);
	void CancelFind(LONG handle) noexcept;
	void FailDiscovery(std::uint64_t id);
	HRESULT	GetDeviceServices(DevicePointer pDevice);
	void StartPortMapping(const PortMappingDiscovery& attempt);
	HRESULT MapPort(const ServicePointer& service, const PortMappingDiscovery& attempt);
	void	DeleteExistingPortMappings(ServicePointer pService);
	void CreatePortMappings(ServicePointer service, const PortMappingDiscovery& attempt);
	HRESULT SaveServices(CComPtr< IEnumUnknown >, const LONG nTotalItems);

	HRESULT InvokeAction(ServicePointer pService, CComBSTR action, LPCTSTR pszInArgString, CString& strResult);

	// Utility functions
	HRESULT CreateSafeArray(const VARTYPE vt, const ULONG nArgs, SAFEARRAY** ppsa);
	INT_PTR CreateVarFromString(const CString& strArgs, VARIANT*** pppVars);
	INT_PTR	GetStringFromOutArgs(const VARIANT* pvaOutArgs, CString& strArgs);
	void	DestroyVars(const INT_PTR nCount, VARIANT*** pppVars);
	HRESULT GetSafeArrayBounds(SAFEARRAY* psa, LONG* pLBound, LONG* pUBound);
	HRESULT GetVariantElement(SAFEARRAY* psa, LONG pos, VARIANT* pvar);
	CString	GetLocalRoutableIP(ServicePointer pService);

// Public members
public:
	std::atomic<DWORD> m_tLastEvent; // When the last event was received?

	// Private members
private:
	std::vector< CAdapt< DevicePointer > >	m_pDevices;
	std::vector< CAdapt< ServicePointer> >	m_pServices;
	std::shared_ptr<std::atomic<std::uint64_t>> m_mappedGeneration = std::make_shared<std::atomic<std::uint64_t>>(0);
	FinderPointer m_pDeviceFinder;
	std::shared_ptr<FinderCallbackContext> m_callbacks = std::make_shared<FinderCallbackContext>();
	CCriticalSection m_discoverySection;
	PortMappingDiscovery m_discovery;
	std::uint64_t m_retryGeneration = 0;
	bool	m_bPortIsFree;
	CString m_sLocalIP;
	CString m_sExternalIP;
	bool	m_bADSL;			// Is the device ADSL?
	bool	m_bADSLFailed;		// Did port mapping failed for the ADSL device?
	bool	m_bInited;
	bool	m_bDisableWANIPSetup;
	bool	m_bDisableWANPPPSetup;
	ServicePointer m_pWANIPService;
};


// IUnknownImplementation defined in Augment

// DeviceFinder Callback
class CDeviceFinderCallback : public IUnknownImplementation< IUPnPDeviceFinderCallback >
{
public:
	CDeviceFinderCallback(const std::shared_ptr<FinderCallbackContext>& context, std::uint64_t id)
	    : m_context(context)
	    , m_generation(id)
	{}

private:
	std::shared_ptr<FinderCallbackContext> m_context;
	const std::uint64_t m_generation;

	HRESULT __stdcall DeviceAdded(LONG nFindData, IUPnPDevice* pDevice);
	HRESULT __stdcall DeviceRemoved(LONG nFindData, BSTR bsUDN);
	HRESULT __stdcall SearchComplete(LONG nFindData);
};


// Service Callback
class CServiceCallback : public IUnknownImplementation< IUPnPServiceCallback >
{
public:
	CServiceCallback(const std::shared_ptr<std::atomic<std::uint64_t>>& mapped, std::uint64_t id)
	    : m_mapped(mapped)
	    , m_generation(id)
	{}

private:
	std::shared_ptr<std::atomic<std::uint64_t>> m_mapped;
	const std::uint64_t m_generation;

	HRESULT __stdcall StateVariableChanged(IUPnPService* pService, LPCWSTR pszStateVarName, VARIANT varValue);
	HRESULT __stdcall ServiceInstanceDied(IUPnPService* pService);
};
