//
// PacketFramingFacade.h
//
// MFC/Win32 BOOL facade over envy::core::framing (EnvyCore).
// Prefer including PacketLengthValidate.h for the historical surface;
// this header is the explicit strangler bridge for new call sites (#91).
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
//

#pragma once

#include <windows.h>

#include "envycore/packet_framing.hpp"

inline BOOL EnvyCore_Ed2kTcpPacketLengthOk(DWORD nBufferLength, DWORD nHeaderSize, DWORD nLength)
{
	return envy::core::framing::Ed2kTcpPacketLengthOk(nBufferLength, nHeaderSize, nLength) ? TRUE : FALSE;
}

inline BOOL EnvyCore_BtPacketLengthOk(DWORD nLength)
{
	return envy::core::framing::BtPacketLengthOk(nLength) ? TRUE : FALSE;
}

inline BOOL EnvyCore_BtIsKeepAliveLength(DWORD nLength)
{
	return envy::core::framing::BtIsKeepAliveLength(nLength) ? TRUE : FALSE;
}

inline BOOL EnvyCore_BtExtensionPayloadLengthOk(DWORD nLength)
{
	return envy::core::framing::BtExtensionPayloadLengthOk(nLength) ? TRUE : FALSE;
}
