---
name: envy-protocol-refs
description: >-
  Locate Envy protocol reference priority (ED2K/Kad, Gnutella/G2, BitTorrent,
  DC) before changing wire or peer behavior. Use for protocol, packet, crypto,
  NAT, or interoperability work.
---

# Envy protocol references

Before editing protocol/security/interop code, consult sources in this order (`AGENTS.md` §5):

1. Specification / RFC / BEP  
2. Official documentation  
3. Maintained implementation  
4. Relevant reference clients  

## Envy-specific priority

Canonical list: `docs/30_protocols/REFERENCE_IMPLEMENTATIONS.md`.

| Area | Prefer after primary specs |
| --- | --- |
| ED2K / Kad | eMule Community / aMule |
| Gnutella / Gnutella2 | Shareaza-lineage |
| BitTorrent | Official BEPs before libtorrent / qBittorrent / Transmission / BiglyBT |
| DC++ / NMDC / ADC | Only where Envy DC paths are in scope |

## Agent rules

- Separate **reference software** from **protocols Envy actually supports**. Do not add a network only because a reference client has it.
- Record meaningful divergences in the PR validation section.
- High-risk areas need regression evidence or protocol/spec comparison; do not claim `Wire-format impact: none` when the wire can change.
- Prefer smallest compatible change; match surrounding MFC/C++ style.
