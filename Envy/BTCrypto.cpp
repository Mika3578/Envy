//
// BTCrypto.cpp
//
// BitTorrent MSE/PE (Message Stream Encryption / Protocol Encryption)
// Implements BEP-10 compatible encryption using DH key exchange + RC4
//
// This file is part of Envy (getenvy.com) (C) 2016-2026
// Envy is free software; AGPLv3
//

#include "StdAfx.h"
#include "BTCrypto.h"
#include "Buffer.h"
#include "Envy.h"
#include "PacketLengthValidate.h"

static_assert(BT_MSE_PAD_MAX == MSE_PAD_MAX_LEN, "MSE pad send/receive caps must match");

#ifdef _DEBUG
#undef THIS_FILE
static char THIS_FILE[] = __FILE__;
#define new DEBUG_NEW
#endif

// The MSE engine lives in BTCrypto.inl so EnvyTests can compile the same
// bodies against MFC-free stand-ins.
#include "BTCrypto.inl"
