//
// QueryHashTableApplyReset.inl
//
// Production body of CQueryHashTable::ApplyReset. Included from
// QueryHashTable.cpp and from the EnvyTests production-path module so the
// same member function is exercised without copying the mutation order.
//
// Requires: QueryHashTable.h, QueryHashTableMutate.h, QueryHashMaster.
//

bool CQueryHashTable::ApplyReset(DWORD nHashSize, BYTE nInfinity)
{
	// Bind live members so QhtApplyReset mutates this object in place. Group
	// leave/enter callbacks keep QueryHashMaster in sync at the same points
	// as the pre-extraction OnReset body (Remove before free, Add after fill).
	if (!m_pBuffer)
		return false;

	bool bLive = (m_bLive != false);
	DWORD nPatchLength = m_pBuffer->m_nLength;
	int nMembership = (m_pGroup != NULL) ? 1 : 0;
	QhtMutableTable table = {
		m_pHash,
		m_nHash,
		m_nBits,
		m_nInfinity,
		m_nCount,
		bLive,
		m_nCookie,
		nPatchLength,
		m_pGroup != NULL,
		nMembership
	};

	const bool ok = QhtApplyReset(
	    table,
	    nHashSize,
	    nInfinity,
	    nullptr,
	    [](void* pCtx)
	    { QueryHashMaster.Remove(static_cast<CQueryHashTable*>(pCtx)); },
	    [](void* pCtx)
	    { QueryHashMaster.Add(static_cast<CQueryHashTable*>(pCtx)); },
	    this);

	if (!ok)
		return false;

	m_bLive = bLive;
	m_nCookie = GetTickCount();
	m_pBuffer->m_nLength = nPatchLength;
	return true;
}
