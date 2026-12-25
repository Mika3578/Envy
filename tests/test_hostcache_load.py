#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-or-later
"""Exercise production cache loading, migration and pruning with isolated services.

Run with: python3 tests/test_hostcache_load.py (use a Developer shell on Windows).
The archive adapter supplies mixed legacy contacts; the import adapter uses the
production nodes.dat parser. No MFC, disk cache, or network service is needed.
"""

import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest

from extract_thex_test_methods import extract


HARNESS = r'''
#undef NDEBUG  // the checks below call the code under test
#include "KadNodesDat.h"
#include <algorithm>
#include <array>
#include <cassert>
#include <ctime>
#include <iostream>
#include <map>
#include <string>

using BOOL = int;
using DWORD = uint32_t;
using LPCTSTR = const wchar_t*;
struct CString : std::wstring {
    using std::wstring::wstring;
    CString(const std::wstring& s) : std::wstring(s) {}
    operator LPCTSTR() const { return c_str(); }
};
constexpr BOOL TRUE = 1, FALSE = 0;
enum { PROTOCOL_G2, PROTOCOL_G1, PROTOCOL_ED2K, PROTOCOL_BT, PROTOCOL_KAD, PROTOCOL_DC };
enum { MSG_ERROR, MSG_DEBUG };
struct {
    struct { CString DataPath = L"fixture/"; } General;
    struct { DWORD HostExpire = 0, QueryHostDeadline = 0; } Gnutella1, Gnutella2, BitTorrent;
    struct { DWORD TimeoutHandshake = 0, FailureLimit = 3; } Connection;
} Settings;
struct {
    template<class... T> void Message(T...) {}
    CString GetProgramFilesFolder() { return L"programs"; }
    CString GetProgramFilesFolder64() { return L"programs64"; }
    CString GetLocalAppDataFolder() { return L"local"; }
    CString GetAppDataFolder() { return L"roaming"; }
} theApp;
#ifndef _countof
template<class T, size_t N> constexpr int _countof(const T (&)[N]) { return N; }
#endif
struct CException { void Delete() {} };
int archiveVersion = 2;
bool lanMode = false, archiveAvailable = true, archiveOpen = false, fileOpen = false, closeFails = false;
int lockDepth = 0;
struct CQuickLock {
    explicit CQuickLock(int&) { ++lockDepth; }
    ~CQuickLock() { --lockDepth; }
};
struct CFile {
    enum { modeRead = 1, shareDenyWrite = 2, osSequentialScan = 4 };
    bool Open(const CString&, int) { return fileOpen = archiveAvailable; }
    void Close() { fileOpen = false; }
    void Abort() { Close(); }
};
struct CArchive {
    enum { load };
    CArchive(CFile*, int, int) { archiveOpen = true; }
    void Close() {
        archiveOpen = false;
        if (closeFails)
            throw new CException;
    }
    void Abort() { archiveOpen = false; }
};
struct CHostCacheHost {
    int m_nProtocol = PROTOCOL_KAD;
    DWORD m_tAck = 0, m_tSeen = 0, m_tFailure = 0, m_tStats = 0, m_nFailures = 0;
    bool m_bPriority = false;
    bool IsExpired(DWORD tNow) const;
    std::array<uint8_t, 16> m_oGUID{};
    std::array<uint8_t, 4> ip{};
};
using Host = CHostCacheHost;
using CHostCacheHostPtr = Host*;
using CHostCacheMapItr = std::map<unsigned, Host*>::iterator;
struct CHostCacheList {
    int m_pSection = 0;
    int m_nProtocol = PROTOCOL_KAD;
    DWORD m_nCookie = 0;
    void PruneOldHosts(DWORD tNow);
    DWORD GetCount() const { return static_cast<DWORD>(m_Hosts.size()); }
    std::map<unsigned, Host*> m_Hosts;
    ~CHostCacheList() { Clear(); }
    void Clear() { for (auto& h : m_Hosts) delete h.second; m_Hosts.clear(); }
    bool IsEmpty() const { return m_Hosts.empty(); }
    void Add(std::array<uint8_t, 4> ip, uint8_t id) {
        auto* h = new Host;
        h->ip = ip;
        h->m_oGUID[0] = id;
        m_Hosts.emplace(m_Hosts.empty() ? 0 : m_Hosts.rbegin()->first + 1, h);
    }
    CHostCacheMapItr Remove(Host* h) {
        auto it = std::find_if(m_Hosts.begin(), m_Hosts.end(),
                               [h](const auto& entry) { return entry.second == h; });
        delete h;
        return m_Hosts.erase(it);
    }
    int RemoveNodesDatContacts();
};
struct CHostCache {
    enum Fixture { Normal, Stale, Mixed, Failed, Priority, NoFile } fixture = Normal;
    CHostCacheList Gnutella2, Gnutella1, eDonkey, BitTorrent, Kademlia, DC;
    int m_pSection = 0, m_nKadDropped = 0, imports = 0, fallbacks = 0, minimumChecks = 0;
    BOOL Load();
    void ImportKadNodes();
    void Clear() { Kademlia.Clear(); }
    void Serialize(CArchive&) {
        if (fixture != Normal) {
            for (uint8_t i = 1; i <= 20; ++i) {
                Kademlia.Add({192, 0, 2, i}, i);
                auto& host = *Kademlia.m_Hosts.rbegin()->second;
                host.m_tSeen = static_cast<DWORD>(time(nullptr)) - 2 * 86400;
                if (fixture == Mixed && i == 1)
                    host.m_tSeen = static_cast<DWORD>(time(nullptr));
                if (fixture == Priority && i == 1)
                    host.m_bPriority = true;
                if (fixture == Failed) {
                    host.m_tSeen = static_cast<DWORD>(time(nullptr));
                    host.m_nFailures = Settings.Connection.FailureLimit + 1;
                }
            }
            return;
        }
        // Archive boundary: two old imports and a manually added ID-less host.
        Kademlia.Add({77, 2, 0, 192}, 1);
        Kademlia.Add({245, 113, 0, 203}, 2);
        Kademlia.Add({192, 0, 2, 99}, 0);
        m_nKadDropped = KadNodesDatHostCacheNeedsReimport(archiveVersion)
                            ? Kademlia.RemoveNodesDatContacts() : 0;
    }
    int Import(const CString& path, BOOL freshOnly = FALSE) {
        assert(!archiveOpen && !fileOpen && lockDepth == 0);
        if (path != Settings.General.DataPath + L"nodes.dat") {
            assert(freshOnly);
            ++fallbacks;
            return 0;
        }
        assert(!freshOnly);
        ++imports;
        if (fixture == NoFile)
            return 0;
        const uint8_t nodes[] = {
            0,0,0,0, 1,0,0,0, 2,0,0,0,
            1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
            77,2,0,192, 0x40,0x12, 0x36,0x12, 8,
            2,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
            245,113,0,203, 0x41,0x12, 0x36,0x12, 8
        };
        KadNodesDatContact parsed[2]{};
        const auto result = KadNodesDatParse(nodes, sizeof(nodes), parsed, 2, nullptr);
        assert(result.status == KadNodesDatStatus::Ok && result.acceptedCount == 2);
        for (const auto& c : parsed)
            Kademlia.Add({c.ip[0], c.ip[1], c.ip[2], c.ip[3]}, c.id[0]);
        return 2;
    }
    bool CheckMinimumServers(int protocol, bool force = false) {
        if (protocol == PROTOCOL_KAD) {
            ++minimumChecks;
            if (!lanMode && (force || Kademlia.IsEmpty()))
                Import(Settings.General.DataPath + L"nodes.dat", FALSE);
        }
        return true;
    }
};
'''

MAIN = r'''
int main(int argc, char** argv) {
    assert(argc == 3);
    archiveVersion = std::stoi(argv[1]);
    lanMode = std::stoi(argv[2]) != 0;
    CHostCache cache;
    assert(cache.Load());
    assert(cache.Kademlia.m_Hosts.size() == 3);
    if (KadNodesDatHostCacheNeedsReimport(archiveVersion)) {
        assert(cache.imports == 1 && cache.fallbacks == 16 && cache.minimumChecks == 0);
        bool first = false, second = false, idless = false;
        for (const auto& entry : cache.Kademlia.m_Hosts) {
            const auto& h = *entry.second;
            first |= h.m_oGUID[0] == 1 && h.ip == (std::array<uint8_t, 4>{192,0,2,77});
            second |= h.m_oGUID[0] == 2 && h.ip == (std::array<uint8_t, 4>{203,0,113,245});
            idless |= KadNodesDatIdIsZero(h.m_oGUID.data()) &&
                      h.ip == (std::array<uint8_t, 4>{192,0,2,99});
        }
        assert(first && second && idless);
    } else {
        assert(cache.imports == 0 && cache.minimumChecks == 0);
    }
    const int imported = cache.imports;
    archiveAvailable = false;
    assert(!cache.Load());
    assert(cache.imports == imported); // A failed reload must not reuse the drop count.

    // Serialize succeeds but closing the archive throws: Load fails and must not
    // import or persist anything, even though contacts were dropped in memory.
    archiveAvailable = true;
    closeFails = true;
    CHostCache failing;
    assert(!failing.Load());
    assert(failing.imports == 0 && failing.minimumChecks == 0);
    closeFails = false;
    if (archiveVersion == 3) {
        for (auto fixture : {CHostCache::Stale, CHostCache::Failed, CHostCache::NoFile,
                             CHostCache::Mixed, CHostCache::Priority}) {
            CHostCache startup;
            startup.fixture = fixture;
            assert(startup.Load());
            startup.Kademlia.PruneOldHosts(static_cast<DWORD>(time(nullptr)));
            if (fixture == CHostCache::Mixed || fixture == CHostCache::Priority) {
                assert(startup.Kademlia.GetCount() == 1);
                assert(startup.imports == 0 && startup.minimumChecks == 0);
            } else {
                const bool canRestore = !lanMode && fixture != CHostCache::NoFile;
                assert(startup.Kademlia.GetCount() == (canRestore ? 2u : 0u));
                assert(startup.imports == (lanMode ? 0 : 1));
                assert(startup.minimumChecks == 1);
            }
        }
    }
    std::cout << "PASS archive=" << archiveVersion << " LAN=" << lanMode << '\n';
}
'''


class HostCacheLoadTests(unittest.TestCase):
    def test_kad_cache_migration_and_startup_pruning(self):
        root = Path(__file__).resolve().parent.parent
        source = (root / "Envy/HostCache.cpp").read_bytes().decode("latin1").replace("\r\n", "\n")
        methods = [extract(source, signature)[0] for signature in (
            "BOOL CHostCache::Load()",
            "int CHostCacheList::RemoveNodesDatContacts()",
            "void CHostCacheList::PruneOldHosts(DWORD tNow)",
            "bool CHostCacheHost::IsExpired(const DWORD tNow) const",
            "void CHostCache::ImportKadNodes()",
        )]
        with tempfile.TemporaryDirectory(prefix="envy-hostcache-") as tmp:
            cpp = Path(tmp) / "hostcache_load.cpp"
            executable = Path(tmp) / "hostcache_load"
            cpp.write_text(HARNESS + "\n".join(methods) + MAIN, encoding="utf-8")
            compiler = shlex.split(os.environ.get("CXX", "cl" if os.name == "nt" else "g++"))
            if compiler[0].lower() in ("cl", "cl.exe"):
                executable = executable.with_suffix(".exe")
                args = ["/nologo", "/std:c++17", "/W4", "/WX", "/EHsc",
                        f"/I{root / 'Envy'}", str(cpp), f"/Fe:{executable}",
                        f"/Fo:{cpp.with_suffix('.obj')}"]
            else:
                args = ["-std=c++17", "-Wall", "-Wextra", "-Werror", "-pedantic",
                        "-I", str(root / "Envy"), str(cpp), "-o", str(executable)]
            subprocess.run(compiler + args, check=True)
            for version in (1, 2, 1000, 3):
                for lan in (0, 1):
                    with self.subTest(archive_version=version, lan_mode=lan):
                        subprocess.run([str(executable), str(version), str(lan)],
                                       check=True, cwd=tmp)


if __name__ == "__main__":
    unittest.main()
