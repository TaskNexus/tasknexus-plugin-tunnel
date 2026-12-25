import time

from django.core.cache import cache

HEARTBEAT_INDEX_KEY = "tasknexus:tunnel:heartbeat:instances"
HEARTBEAT_ITEM_PREFIX = "tasknexus:tunnel:heartbeat:item:"
HEARTBEAT_TTL_SECONDS = 35


def record_agent_heartbeat(payload: dict) -> dict:
    instance_id = str(payload.get("instance_id") or "").strip()[:128]
    if not instance_id:
        raise ValueError("心跳上报缺少 instance_id。")
    entry = {
        "instance_id": instance_id,
        "config_version": str(payload.get("config_version") or ""),
        "enabled": bool(payload.get("enabled")),
        "state": str(payload.get("state") or "idle"),
        "connected": bool(payload.get("connected")),
        "tunnel_server_url": str(payload.get("tunnel_server_url") or ""),
        "enabled_channels": list(payload.get("enabled_channels") or []),
        "desired_tunnels": int(payload.get("desired_tunnels") or 0),
        "active_tunnels": int(payload.get("active_tunnels") or 0),
        "connected_at": payload.get("connected_at") or None,
        "last_heartbeat": str(payload.get("last_heartbeat") or ""),
        "requests_forwarded": int(payload.get("requests_forwarded") or 0),
        "last_error": str(payload.get("last_error") or ""),
        "seen_at": int(time.time()),
    }
    cache.set(f"{HEARTBEAT_ITEM_PREFIX}{instance_id}", entry, timeout=HEARTBEAT_TTL_SECONDS)
    known = cache.get(HEARTBEAT_INDEX_KEY)
    instance_ids = set(known) if isinstance(known, (list, set, tuple)) else set()
    instance_ids.add(instance_id)
    cache.set(HEARTBEAT_INDEX_KEY, sorted(instance_ids), timeout=HEARTBEAT_TTL_SECONDS * 4)
    return entry


def list_live_agent_heartbeats() -> list[dict]:
    known = cache.get(HEARTBEAT_INDEX_KEY)
    if not isinstance(known, (list, set, tuple)):
        return []
    live: list[dict] = []
    surviving_ids: list[str] = []
    for instance_id in sorted(set(str(item) for item in known)):
        entry = cache.get(f"{HEARTBEAT_ITEM_PREFIX}{instance_id}")
        if isinstance(entry, dict):
            live.append(entry)
            surviving_ids.append(instance_id)
    if len(surviving_ids) != len(known):
        cache.set(HEARTBEAT_INDEX_KEY, surviving_ids, timeout=HEARTBEAT_TTL_SECONDS * 4)
    return live


def summarize_agent_heartbeats(instances: list[dict]) -> dict:
    connected_instances = sum(1 for item in instances if item.get("connected"))
    active_tunnels = sum(int(item.get("active_tunnels") or 0) for item in instances)
    desired_tunnels = sum(int(item.get("desired_tunnels") or 0) for item in instances)
    requests_forwarded = sum(int(item.get("requests_forwarded") or 0) for item in instances)
    errors = [str(item.get("last_error") or "") for item in instances if item.get("last_error")]

    state = "idle"
    if instances:
        if connected_instances > 0:
            state = "connected"
        elif errors:
            state = "error"
        elif any(item.get("state") == "connecting" for item in instances):
            state = "connecting"

    return {
        "connected": connected_instances > 0,
        "state": state,
        "online_instances": len(instances),
        "connected_instances": connected_instances,
        "active_tunnels": active_tunnels,
        "desired_tunnels": desired_tunnels,
        "requests_forwarded": requests_forwarded,
        "last_error": errors[0] if errors else "",
        "instances": instances,
    }
