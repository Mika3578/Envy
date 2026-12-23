**ED2K file status and hashset deferral (#495)** - A transient Library lock timeout no longer answers ED2K `FILESTATUSREQUEST`, `HASHSETREQUEST` or `HASHSETREQUEST2` with a false `FILENOTFOUND` for a shared-only file. A file with an unavailable or incomplete part hashset also defers the hashset reply so the peer can retry. A genuine miss keeps the existing negative reply, and files smaller than one part still return the empty hashset when their root is available.

Shared files use their advertised size for hashset replies, including virtual MP3 files whose ID3 tags are excluded from hashing.
