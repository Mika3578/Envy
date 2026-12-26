//
// MiniUPnP.h
//
// This file is part of Envy (getenvy.com) ù 2016-2018
// Portions copyright Shareaza 2014 and PeerProject 2014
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
#include "ThreadImpl.h"
#include <string>
#include <vector>

class CMiniUPnP : public CUPnP, public CThreadImpl
{
public:
	CMiniUPnP();
	virtual ~CMiniUPnP();

public:
	virtual void DeletePorts();
	virtual void StartDiscovery();
	virtual void StopAsyncFind();
	virtual bool IsAsyncFindRunning();

protected:
	// Only lifecycle callers take this lock. The worker must be able to exit
	// while a stop or cleanup waits for it.
	CCriticalSection m_pLifecycle;
	PortMappingWorkerShutdown m_shutdown;
	void StopWorker(bool remove);
	struct OwnedMapping
	{
		std::string controlURL;
		std::string serviceType;
		WORD port;
		PortMappingProtocol protocol;
	};
	std::vector<OwnedMapping> m_ownedMappings;
	CStringA	m_sControlURL;
	CStringA	m_sServiceType;
	CStringA	m_sExternalAddress;

	// Map+verify one protocol (TCP or UDP). On failure leaves *pnCommandResult set.
	PortMappingStep MapAndVerifyProtocol(PortMappingProtocol protocol, WORD nPort, const char* pszInternalIP, int& nCommandResult);
	bool IsCurrentMapping(const OwnedMapping& mapping, WORD port) const;
	bool TryRemoveMapping(const OwnedMapping& mapping);
	void RemoveOwnedMapping(WORD port, PortMappingProtocol protocol);
	void CleanOwnedMappings(WORD keepPort);
	// Map TCP then UDP for one local/external port; cleans up on partial failure.
	bool TryMapPortPair(WORD nPort, const char* pszInternalIP, int& nCommandResult);
	// Retry transient mapping failures for the bound TCP/UDP port.
	bool TryMapWithPortRetries(WORD nPort, const char* pszInternalIP, int& nCommandResult);

	void OnRun();
};
