"""Advanced DNS: dynamic DNS updater for Synology DSM 7.

IPv6 first: the AAAA record gets the NAS's own global IPv6 address. An A
record is published only when the public IPv4 address is really reachable
from the internet (not behind DS-Lite or carrier-grade NAT).

Only the Python 3.8 standard library is used (DSM 7 ships Python 3.8).
"""

__all__ = ["paths"]
