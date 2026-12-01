#!/usr/bin/env python3
"""Stoatmod production watchdog. Run every minute by stoatmod-watchdog.timer.

Checks the AI classifier, the bot heartbeat, the systemd services and disk space. It repairs what it can (restarts the AI
tunnel, optionally asks the GPU host to start its classifier) and posts an alert to a Stoat webhook when a component has failed
for ALERT_AFTER_MINUTES in a row, again every REPEAT_HOURS while it stays down, and once when it recovers.

Settings come from the bot's .env (LOCAL_AI_BASE_URL, LOCAL_AI_EXPECTED_VERSION, MODERATION_DATABASE_PATH) and from
ops/watchdog.env (see ops/watchdog.env.example). Alerts are written for a public channel: they only name the component
("Stoatmod bot", "AI moderation", "Website and dashboard") and how long it has been down. Details go to the journal.

Written after an October 2026 outage: the AI host lost the production SSH key, production rebooted, the tunnel could not
reconnect and nobody noticed for ~36 hours. Since November 2026 it also checks that the dashboard API can still write to
the database (restarting the API if not) and that the database's write-ahead log is not growing without bound, after a
stuck database connection went unnoticed for 29 hours.
"""

from __future__ import annotations

import json
import os
import shutil
import sqlite3
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

ROOT = os.environ.get("STOATMOD_ROOT", "/opt/stoatmod")
STATE_PATH = "/var/lib/stoatmod-watchdog/state.json"
ALERT_AFTER_MINUTES = 3
REPEAT_HOURS = 6
HEARTBEAT_MAX_AGE = 180
DISK_MAX_PERCENT = 90
BOT_SERVICE = "stoatmod-bot"
API_SERVICE = "stoat-dashboard-api"
DEFAULT_SERVICES = "stoatmod-bot,stoat-dashboard-api,stoat-dashboard-web"
DASHBOARD_API = "http://127.0.0.1:8081"
API_RESTART_AFTER_MINUTES = 3  # of failed database checks before the dashboard API is restarted
API_RESTART_SPACING = 900  # seconds between such restarts
WAL_MAX_BYTES = 512 * 1024 * 1024
PUBLIC_DOWN = {
    "Stoatmod bot": "The bot is offline, so commands and moderation are not working.",
    "AI moderation": "AI message and image checks are paused. Commands and the other protections keep working.",
    "Website and dashboard": "The website or the dashboard may not load.",
}
# Since November 2026 the AI host falls back to a text-only backup mode when its GPU fails (/health "text_only": true).
# Fixed public wording, same rule as above.
PUBLIC_TEXT_ONLY = ("AI image checks are paused while AI moderation runs in a text-only backup mode. Messages are still "
                    "checked by AI, and commands and the other protections keep working. Image checks come back "
                    "automatically.")
PUBLIC_FULL_AGAIN = "AI image checks are working again. AI moderation is fully back."


def in_planned_maintenance(ops: dict[str, str], component: str, now: float) -> bool:
    """PLANNED_MAINTENANCE="AI moderation|2026-10-21T18:00:00Z|2026-10-21T22:00:00Z; ..." (component|start|end, UTC)."""
    for window in ops.get("PLANNED_MAINTENANCE", "").split(";"):
        parts = [part.strip() for part in window.split("|")]
        if len(parts) != 3 or parts[0] != component:
            continue
        try:
            start, end = (datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp() for value in parts[1:])
        except ValueError:
            continue
        if start <= now < end:
            return True
    return False


# Fixed public wording for planned-maintenance announcements (same rule as PUBLIC_DOWN: no internal detail).
PUBLIC_PLANNED = {
    "Stoatmod bot": "The bot, so commands and moderation, may be unavailable for a short time.",
    "AI moderation": "AI message and image checks may be paused for a short time.",
    "Website and dashboard": "The website or the dashboard may not load for a short time.",
}
ANNOUNCE_START_GRACE = 30 * 60  # a window first seen this long after it began is not announced as "started"
ANNOUNCE_END_GRACE = 6 * 3600  # likewise for "finished"
ANNOUNCE_KEEP = 7 * 86400  # how long announcement bookkeeping is kept after a window ends


def planned_windows(ops: dict[str, str]) -> list[dict]:
    """PLANNED_MAINTENANCE windows for known public components, one per distinct start/end, listing their components."""
    windows: dict[tuple[float, float], dict] = {}
    for window in ops.get("PLANNED_MAINTENANCE", "").split(";"):
        parts = [part.strip() for part in window.split("|")]
        if len(parts) != 3 or parts[0] not in PUBLIC_PLANNED:
            continue
        try:
            start, end = (datetime.fromisoformat(value.replace("Z", "+00:00")).timestamp() for value in parts[1:])
        except ValueError:
            continue
        if end <= start:
            continue
        entry = windows.setdefault((start, end), {"start": start, "end": end, "components": []})
        if parts[0] not in entry["components"]:
            entry["components"].append(parts[0])
    return list(windows.values())


def utc_text(timestamp: float) -> str:
    moment = datetime.fromtimestamp(timestamp, timezone.utc)
    return f"{moment.day} {moment:%B %Y}, {moment:%H:%M} UTC"


def announce_planned(ops: dict[str, str], state: dict, now: float, webhook: str) -> None:
    """Tell the public channel about planned maintenance: once when it is scheduled, once when it starts, once when it ends.

    Only the fixed public component wording is used. A failed post is retried on the next run; a window first seen long
    after it began or ended is never announced, so old configuration cannot produce stale posts."""
    if not webhook:
        return
    announced = state.setdefault("announced", {})
    for key in list(announced):
        try:
            if float(key.split("|")[1]) < now - ANNOUNCE_KEEP:
                del announced[key]
        except (IndexError, ValueError):
            del announced[key]

    def send(title: str, description: str, colour: str) -> bool:
        try:
            post_alert(webhook, title, description, colour)
            return True
        except Exception as exc:  # noqa: BLE001 - alerting must never crash the watchdog
            log(f"announcement failed: {type(exc).__name__}")
            return False

    for window in planned_windows(ops):
        start, end = window["start"], window["end"]
        entry = announced.setdefault(f"{start:.0f}|{end:.0f}", {})
        lines = "\n".join(f"- {PUBLIC_PLANNED[name]}" for name in window["components"])
        if now >= end:
            if not entry.get("ended"):
                if entry.get("posted") and now - end < ANNOUNCE_END_GRACE and not send(
                        "Planned maintenance finished",
                        "The planned maintenance window has ended. If something still looks wrong, see the status page.",
                        "#3BA55D"):
                    continue
                entry["ended"] = now
        elif now < start:
            if not entry.get("scheduled") and send(
                    "Planned maintenance scheduled",
                    f"Planned maintenance is scheduled from {utc_text(start)} to {utc_text(end)}. During that time:\n{lines}\n"
                    "See the status page for updates.", "#5B8DEF"):
                entry["scheduled"] = entry["posted"] = now
        elif not entry.get("started"):
            late = now - start >= ANNOUNCE_START_GRACE
            if late or send(
                    "Planned maintenance has started",
                    f"Planned maintenance is in progress and should be finished by {utc_text(end)}.\n{lines}\n"
                    "See the status page for updates.", "#5B8DEF"):
                entry["started"] = now
                if not late:
                    entry["posted"] = now


def format_minutes(minutes: int) -> str:
    if minutes < 90:
        return f"{minutes} minutes"
    hours = minutes / 60
    return f"{hours:.0f} hours" if hours < 48 else f"{hours / 24:.0f} days"


def read_env(path: str) -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip().strip('"').strip("'")
    except OSError:
        pass
    return values


def log(message: str) -> None:
    print(message, flush=True)


def run(args: list[str], timeout: int = 30) -> tuple[int, str]:
    try:
        done = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        return done.returncode, (done.stdout + done.stderr).strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, str(exc)


_ai_health: dict = {}  # last /health body read by check_ai, for ai_text_only


def check_ai(env: dict[str, str]) -> str | None:
    base = env.get("LOCAL_AI_BASE_URL", "http://127.0.0.1:18006").rstrip("/")
    expected = env.get("LOCAL_AI_EXPECTED_VERSION", "")
    _ai_health.clear()
    try:
        with urllib.request.urlopen(base + "/health", timeout=20) as response:
            body = json.loads(response.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        return f"the AI service is not answering through the tunnel ({type(exc).__name__})"
    if isinstance(body, dict):
        _ai_health.update(body)
    if body.get("ok") is not True:
        return "the AI service reports it is not healthy"
    if expected and body.get("version") != expected:
        return f"the AI service runs version {body.get('version')!r} but production expects {expected!r} (moderation fails open)"
    vision = body.get("vision")
    if not isinstance(vision, dict) or vision.get("enabled") is not True:
        return "the AI service has image scanning disabled"
    return None


def ai_text_only(env: dict[str, str]) -> bool:
    """Whether the AI host is serving from its CPU fallback (text checks only, image checks paused)."""
    return _ai_health.get("text_only") is True


def check_heartbeat(env: dict[str, str]) -> str | None:
    path = env.get("MODERATION_DATABASE_PATH", f"{ROOT}/moderation.db")
    try:
        connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=10)
        row = connection.execute("SELECT value FROM app_metadata WHERE key='system_heartbeat:bot'").fetchone()
        connection.close()
    except sqlite3.Error as exc:
        return f"the moderation database cannot be read ({exc})"
    if row is None:
        return "the bot has never written a heartbeat"
    try:
        heartbeat = json.loads(row[0])
        updated = datetime.fromisoformat(str(heartbeat["updated_at"]))
    except (ValueError, KeyError, TypeError):
        return "the bot heartbeat is unreadable"
    if updated.tzinfo is None:
        updated = updated.replace(tzinfo=timezone.utc)
    age = (datetime.now(timezone.utc) - updated).total_seconds()
    if age > HEARTBEAT_MAX_AGE:
        return f"the bot has not sent a heartbeat for {int(age // 60)} minutes"
    if not (heartbeat.get("details") or {}).get("connected", True):
        return "the bot is running but not connected to Stoat"
    return None


def check_dashboard_database(ops: dict[str, str]) -> str | None:
    """Whether the dashboard API can still take the database write lock.

    A running service and a readable database are not enough: on 2026-11-21 the API's connection was stuck in an old
    transaction for 29 hours. It kept answering reads (from a frozen snapshot), so systemd and the heartbeat check saw
    nothing, while every dashboard login and setting change failed."""
    url = ops.get("DASHBOARD_API_URL", DASHBOARD_API).rstrip("/") + "/api/health/database"
    try:
        with urllib.request.urlopen(url, timeout=10) as response:
            return None if response.status == 200 else f"the dashboard API database check answered {response.status}"
    except urllib.error.HTTPError as exc:
        return f"the dashboard API cannot write to the database (HTTP {exc.code})"
    except (urllib.error.URLError, OSError) as exc:
        return f"the dashboard API database check failed ({type(exc).__name__})"


def check_database_log(env: dict[str, str]) -> str | None:
    """A write-ahead log that keeps growing means some connection holds an old transaction. Internal only."""
    path = env.get("MODERATION_DATABASE_PATH", f"{ROOT}/moderation.db") + "-wal"
    try:
        size = os.path.getsize(path)
    except OSError:
        return None
    if size > WAL_MAX_BYTES:
        return f"the database write-ahead log is {size // (1024 * 1024)} MB; a connection is holding an old transaction"
    return None


def check_service(name: str) -> str | None:
    code, output = run(["systemctl", "is-active", name])
    return None if output == "active" else f"{name} is {output or 'not active'}"


def check_disk() -> str | None:
    usage = shutil.disk_usage("/")
    percent = usage.used * 100 / usage.total
    return f"the production disk is {percent:.0f}% full" if percent >= DISK_MAX_PERCENT else None


def kick_gpu_host(ops: dict[str, str]) -> str:
    """Ask the GPU host to start its classifier. The key only runs /workspace/ops/ensure_service.sh there."""
    host, port, key = ops.get("GPU_HOST"), ops.get("GPU_PORT", "22"), ops.get("GPU_KICK_KEY")
    if not host or not key or not os.path.exists(key):
        return "no GPU kick key configured"
    code, output = run([
        "ssh", "-T", "-p", port, "-i", key, "-o", "BatchMode=yes", "-o", "ConnectTimeout=15",
        "-o", "StrictHostKeyChecking=yes", "-o", f"UserKnownHostsFile={ops.get('GPU_KNOWN_HOSTS') or ROOT + '/.ssh-ai/known_hosts'}",
        f"root@{host}",
    ], timeout=60)
    lines = [line for line in output.splitlines() if line.strip() and "vast.ai" not in line and "Have fun" not in line
             and "Pseudo-terminal will not be allocated" not in line]
    if "Permission denied" in output:
        return "the GPU host rejected the production SSH key"
    if "Host key verification failed" in output:
        return "the GPU host's SSH host key changed (the instance may have been replaced)"
    return (lines[-1] if lines else f"exit {code}")[:200]


def post_alert(url: str, title: str, description: str, colour: str) -> None:
    parsed = urllib.parse.urlparse(url)
    path = parsed.path.rstrip("/")
    if parsed.hostname == "stoat.chat" and path.startswith("/webhooks/"):
        path = "/api" + path
    api_url = parsed._replace(path=path, params="", query="", fragment="").geturl()
    payload = {"embeds": [{"title": title, "description": description[:1900], "colour": colour}],
               "mention_everyone": False, "mention_online": False}
    request = urllib.request.Request(api_url, data=json.dumps(payload).encode(), method="POST",
                                     headers={"Content-Type": "application/json", "User-Agent": "stoatmod-watchdog"})
    with urllib.request.urlopen(request, timeout=20) as response:
        if response.status >= 300:
            raise RuntimeError(f"HTTP {response.status}")


def main() -> int:
    env = read_env(f"{ROOT}/.env")
    ops = read_env(f"{ROOT}/ops/watchdog.env")
    webhook = ops.get("ALERT_WEBHOOK_URL", "")
    try:
        with open(STATE_PATH, encoding="utf-8") as handle:
            state = json.load(handle)
    except (OSError, ValueError):
        state = {}
    now = time.time()
    try:
        announce_planned(ops, state, now, webhook)
    except Exception as exc:  # noqa: BLE001 - announcements must never stop the health checks
        log(f"announcements failed: {type(exc).__name__}")

    tunnel = ops.get("AI_TUNNEL_SERVICE", "").strip()
    services = [name.strip() for name in ops.get("WATCH_SERVICES", DEFAULT_SERVICES).split(",") if name.strip()]
    if tunnel and tunnel not in services:
        services.append(tunnel)
    # Public alert components and the checks behind them. Disk space is internal and never posted.
    components = {
        "Stoatmod bot": ["bot heartbeat"] + [name for name in services if name == BOT_SERVICE],
        "AI moderation": ["ai"] + [name for name in services if name == tunnel],
        "Website and dashboard": [name for name in services if name not in (BOT_SERVICE, tunnel)] + ["dashboard database"],
    }

    results: dict[str, str | None] = {"ai": check_ai(env), "bot heartbeat": check_heartbeat(env), "disk": check_disk(),
                                      "dashboard database": check_dashboard_database(ops),
                                      "database log": check_database_log(env)}
    for name in services:
        results[name] = check_service(name)

    # A dashboard API stuck on its database does not crash, so systemd never restarts it. Restart it here.
    if results["dashboard database"] and API_SERVICE in services and not results.get(API_SERVICE):
        failures = state.get("dashboard database", {}).get("failures", 0) + 1
        repairs = state.setdefault("repairs", {})
        if failures >= API_RESTART_AFTER_MINUTES and now - repairs.get(API_SERVICE, 0) >= API_RESTART_SPACING:
            run(["systemctl", "restart", API_SERVICE])
            repairs[API_SERVICE] = now
            log(f"restarted {API_SERVICE}: {results['dashboard database']}")

    # Repairs. systemd restarts crashed services itself; the tunnel and the GPU classifier need help.
    if results["ai"]:
        failures = state.get("ai", {}).get("failures", 0) + 1
        if tunnel and (results[tunnel] or failures % 5 == 0):
            run(["systemctl", "restart", tunnel])
            log(f"restarted {tunnel}")
        if failures >= 2:
            kick = kick_gpu_host(ops)
            log(f"gpu kick: {kick}")
            healthy = kick.startswith("healthy")  # "healthy", or "healthy-text-only" from the CPU fallback
            if tunnel and healthy and not failures % 5 == 0:
                # The classifier is fine on the GPU host, so the tunnel is the broken part.
                run(["systemctl", "restart", tunnel])
                log(f"restarted {tunnel} (GPU side healthy)")
            if not healthy and kick != "no GPU kick key configured":
                results["ai"] = f"{results['ai']}; GPU host: {kick}"
    text_only = not results["ai"] and ai_text_only(env)
    if text_only:
        log("AI text-only mode: the GPU host is serving from its CPU fallback, image checks are paused")

    # Internal detail goes to the journal only (journalctl -u stoatmod-watchdog).
    for name, problem in results.items():
        entry = state.setdefault(name, {"failures": 0})
        if problem:
            entry["failures"] = entry.get("failures", 0) + 1
            log(f"FAIL {name}: {problem} ({entry['failures']} min)")
        else:
            state[name] = {"failures": 0}

    # The alert webhook posts to a PUBLIC channel: only fixed uptime wording per component, never the internal detail above
    # (no versions, hosts, service names, keys, paths or error text).
    public = state.setdefault("public", {})
    scope = state.setdefault("ai_scope", {"minutes": 0, "notified": 0})
    for component, checks in components.items():
        entry = public.setdefault(component, {"minutes": 0, "alerted_at": 0})
        if any(results.get(check) for check in checks):
            entry["minutes"] += 1
            due = entry["minutes"] >= ALERT_AFTER_MINUTES and now - entry.get("alerted_at", 0) >= REPEAT_HOURS * 3600
            if due and webhook:
                try:
                    if in_planned_maintenance(ops, component, now):
                        post_alert(webhook, f"{component}: planned maintenance", f"{PUBLIC_DOWN[component]} "
                                   "This is planned maintenance; see the status page for the expected end time.", "#5B8DEF")
                    else:
                        post_alert(webhook, f"{component}: outage", f"{PUBLIC_DOWN[component]} Down for about "
                                   f"{format_minutes(entry['minutes'])}. It is being repaired automatically.", "#ED4245")
                    entry["alerted_at"] = now
                except Exception as exc:  # noqa: BLE001 - alerting must never crash the watchdog
                    log(f"alert failed: {type(exc).__name__}")
        else:
            partial = component == "AI moderation" and text_only
            if entry.get("alerted_at") and webhook:
                try:
                    if partial:
                        post_alert(webhook, f"{component}: text-only mode",
                                   f"AI message checks are working again after about {format_minutes(entry['minutes'])}. "
                                   f"{PUBLIC_TEXT_ONLY}", "#FAA61A")
                        scope["notified"] = now
                    else:
                        post_alert(webhook, f"{component}: back to normal",
                                   f"{component} is working again after about {format_minutes(entry['minutes'])}.", "#3BA55D")
                        if component == "AI moderation":
                            scope["notified"] = 0  # "back to normal" also covers the end of a text-only period
                except Exception as exc:  # noqa: BLE001
                    log(f"recovery alert failed: {type(exc).__name__}")
            public[component] = {"minutes": 0, "alerted_at": 0}

    # Text-only backup mode is not an outage, but the public channel hears when it starts (after ALERT_AFTER_MINUTES, or
    # straight away when it ends an announced outage, above) and once when image checks are back.
    if text_only:
        scope["minutes"] = scope.get("minutes", 0) + 1
        if not scope.get("notified") and scope["minutes"] >= ALERT_AFTER_MINUTES and webhook:
            try:
                post_alert(webhook, "AI moderation: text-only mode", PUBLIC_TEXT_ONLY, "#FAA61A")
                scope["notified"] = now
            except Exception as exc:  # noqa: BLE001
                log(f"text-only alert failed: {type(exc).__name__}")
    elif not results["ai"]:
        if scope.get("notified") and webhook:
            try:
                post_alert(webhook, "AI moderation: back to normal", PUBLIC_FULL_AGAIN, "#3BA55D")
            except Exception as exc:  # noqa: BLE001
                log(f"full-service alert failed: {type(exc).__name__}")
                scope["minutes"] = 0  # retried next run
            else:
                state["ai_scope"] = {"minutes": 0, "notified": 0}
        else:
            state["ai_scope"] = {"minutes": 0, "notified": 0}

    os.makedirs(os.path.dirname(STATE_PATH), exist_ok=True)
    with open(STATE_PATH + ".tmp", "w", encoding="utf-8") as handle:
        json.dump(state, handle)
    os.replace(STATE_PATH + ".tmp", STATE_PATH)
    if not any(results.values()):
        log("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
