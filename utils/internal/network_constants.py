"""Tunable constants for internal network scanning."""

DEFAULT_BATCH_SIZE = 2000
DEFAULT_PROGRESS_CHUNK = 100

# Thread-pool sizing: min(cap, cpu_count * multiplier)
DEFAULT_MAX_WORKER_CAP = 128
DEFAULT_WORKER_MULTIPLIER = 4

INTERFACE_POLL_INTERVAL_SECONDS = 1.0

# ── Host discovery ──────────────────────────────────────────────────────────
# ICMP is filtered on most modern estates, so a sweep that relies on it alone
# under-reports the live set and every downstream number inherits the bias.
# These are the fallback methods, in escalating cost order.
#
# TCP ping ports are chosen for signal, not coverage: a refusal (RST) proves a
# host is alive just as well as an accept, so a handful of common ports catch
# almost everything a firewall leaves reachable.
DEFAULT_TCP_PING_PORTS: tuple[int, ...] = (80, 443, 22, 445, 3389, 8080, 8443)
DEFAULT_UDP_PING_PORTS: tuple[int, ...] = (137, 161)

DISCOVERY_TIMEOUT_SECONDS = 1.0
DISCOVERY_MAX_WORKER_CAP = 128
DISCOVERY_WORKER_MULTIPLIER = 8

#: Ceiling on how many ICMP-missed hosts the fallback methods will probe. On a
#: /16 the ICMP-missed set is the whole address space, and TCP+UDP pinging all of
#: it costs hours for no extra answer. Beyond the ceiling the sweep is truncated
#: and the truncation is reported, never hidden.
DISCOVERY_FALLBACK_TARGET_CAP = 4096
#: Ceiling on how many candidate addresses are materialised at all.
DISCOVERY_MAX_CANDIDATES = 65536

# ── Port / service inventory ────────────────────────────────────────────────
NMAP_BIN = "nmap"
#: Hosts per nmap invocation. One unbounded scan of a /16 cannot be interrupted
#: usefully and loses all completed work if it dies; chunking keeps partial
#: results and bounds memory.
PORT_SCAN_CHUNK_HOSTS = 256
#: Wall-clock budgets. `--host-timeout` stops one dead host from stalling the
#: chunk, and the process timeout stops the chunk from stalling the run.
PORT_SCAN_HOST_TIMEOUT = "300s"
PORT_SCAN_PROCESS_TIMEOUT = 1800
PORT_SCAN_TOP_PORTS = 1000
#: Timing template. T4 is aggressive-but-not-reckless; nmap's own default (T3)
#: makes a /24 take long enough to matter in a live engagement.
PORT_SCAN_TIMING = "T4"

# ── Unauthenticated enumeration ─────────────────────────────────────────────
NAME_QUERY_TIMEOUT_SECONDS = 1.5
NAME_QUERY_WORKER_CAP = 64
SNMP_TIMEOUT_SECONDS = 2.0
SNMP_COMMUNITIES: tuple[str, ...] = ("public",)
DNS_ZONE_TRANSFER_TIMEOUT_SECONDS = 10.0
KERBEROS_ENUM_TIMEOUT_SECONDS = 180
UNAUTH_ENUM_PROCESS_TIMEOUT = 900
