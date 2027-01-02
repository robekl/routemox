"""What the web page must know about the program, such as how long a change waits to be confirmed. The page has no copy
of its own: the server puts this into index.html. Defaults are not here. They come with the settings, from the router
that will save them."""

from routemox import (
    accounts,
    alerts,
    change,
    event_text,
    handover,
    history,
    metrics,
    public_keys,
    seen,
    settings,
    timeline,
)
from routemox.generate import tailscale
from routemox.installer.plan import RESTART_SECONDS

FACTS = {
    "confirm_minutes": change.CONFIRM_SECONDS // 60,
    "handover_seconds": handover.PAUSE_SECONDS,
    "force_seconds": handover.FORCE_SECONDS,
    "restart_seconds": RESTART_SECONDS,
    "session_days": accounts.LONGEST_SECONDS // 86400,
    "events_kept": timeline.KEEP,
    "admins_only": timeline.ADMINS_ONLY,
    "failed": event_text.FAILED,
    "changes": event_text.CHANGES,
    "alert_events": settings.ALERT_EVENTS,
    "alerts_per_hour": alerts.MOST_PER_HOUR,
    "alert_troubles": alerts.WORDS,
    "changes_kept": history.KEEP,
    "addresses_days": seen.KEEP_SECONDS // 86400,
    "traffic": metrics.VALUES,
    "network_sizes": [settings.SMALLEST_NETWORK, settings.LARGEST_NETWORK],
    "pools": settings.POOLS,
    "router_hosts": list(settings.ROUTER_HOSTS.values()),
    "lease_minutes": settings.LEASE_MINUTES,
    "ipv6_blocks": settings.IPV6_BLOCKS,
    "dns_services": {name: service.addresses[0] for name, service in settings.DNS_SERVICES.items()},
    "mapped_ports": settings.MAPPED_PORTS,
    "line_types": settings.LINE_TYPES,
    "rsa_bits": public_keys.RSA_BITS[0],
    "tailscale": {"tag": tailscale.TAG, "ports": tailscale.PORTS},
}
