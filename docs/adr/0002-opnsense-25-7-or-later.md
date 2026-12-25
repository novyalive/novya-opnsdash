# ADR 0002: only OPNsense 25.7 and later

OPNsense's ACL compares the raw URL, case-sensitively. Up to 25.1 the patterns are in camelCase, from 25.7 in snake_case, and a non-admin user gets a 403 with the wrong one. 25.7 also introduces Source Networks, which limits group privileges by source address and which we rely on to protect the API keys.

Older versions are refused at registration with a clear message, instead of supporting two URL styles without the address restriction.
