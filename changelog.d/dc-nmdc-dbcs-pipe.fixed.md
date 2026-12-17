**NMDC DBCS pipe framing** - Sanitize double-byte encodings whose trail byte is ASCII `|` so NMDC command terminators are not injected mid-field on DBCS hubs.
