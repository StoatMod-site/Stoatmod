"""Log-channel entries for channel moves, channel deletions and nickname changes.

Stoat's gateway events say what changed but not who changed it. Stoat's audit log
(``GET /servers/{id}/audit_logs``) does, but reading it needs the View Audit Logs permission
(bit 1 << 40), which servers have to give the bot. Each change is matched to the newest audit
record of the same kind; without the permission the entry is still logged and says how to show who.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Iterable, Mapping, Sequence

import aiohttp

logger = logging.getLogger(__name__)

DEFAULT_API_BASE = "https://api.stoat.chat/0.8"
VIEW_AUDIT_LOGS = 1 << 40
# After Stoat refuses for lack of View Audit Logs, ask again only after this long.
PERMISSION_RECHECK_SECONDS = 600.0
# Stoat may write the audit record a moment after the gateway event: look, then look once more.
LOOKUP_DELAYS = (1.5, 3.5)
# An audit record further than this from the event time belongs to another change.
MATCH_WINDOW_MS = 90_000
AUDIT_PAGE_SIZE = 50

NO_CATEGORY = "No category"
NO_NICKNAME = "(no nickname)"
UNKNOWN_VALUE = "(unknown)"
ACTOR_SELF = "the member themselves"
ACTOR_NEEDS_PERMISSION = "unknown (give Stoatmod the **View Audit Logs** permission to show who)"
ACTOR_NOT_FOUND = "unknown (not found in Stoat's audit log)"

_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
_MARKDOWN = str.maketrans({c: "\\" + c for c in "\\*_`~|>#[]"})


def ulid_time_ms(value: object) -> int | None:
    """Creation time in milliseconds encoded in a ULID (Stoat IDs are ULIDs)."""
    text = str(value or "").upper()
    if len(text) != 26:
        return None
    total = 0
    for char in text[:10]:
        index = _CROCKFORD.find(char)
        if index < 0:
            return None
        total = total * 32 + index
    return total


def _raw_bits(value: object) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value
    inner = getattr(value, "value", None)
    return inner if isinstance(inner, int) and not isinstance(inner, bool) else 0


def has_view_audit_logs(server: Any, member: Any) -> bool:
    """Whether ``member`` holds View Audit Logs in ``server``, worked out from the raw role values.

    stoat.py's ``permissions_for`` can't say: it only knows flags up to bit 38, and its
    ``&= ~deny`` step for each role clears bit 40 even when a role grants it.
    """
    member_id = str(getattr(member, "id", "") or "")
    if member_id and member_id == str(getattr(server, "owner_id", "") or ""):
        return True
    value = _raw_bits(getattr(server, "raw_default_permissions", 0))
    raw_roles = getattr(server, "roles", None) or {}
    roles = raw_roles if isinstance(raw_roles, dict) else {getattr(role, "id", None): role for role in raw_roles}
    held = [roles[role_id] for role_id in (getattr(member, "role_ids", None) or []) if role_id in roles]
    # Same order as Stoat: the lowest role (largest rank number) first, so higher roles override it.
    for role in sorted(held, key=lambda role: getattr(role, "rank", 0), reverse=True):
        override = getattr(role, "permissions", None)
        value |= _raw_bits(getattr(override, "raw_allow", 0))
        value &= ~_raw_bits(getattr(override, "raw_deny", 0))
    return bool(value & VIEW_AUDIT_LOGS)


def plain(value: object, limit: int = 80) -> str:
    """User-chosen text made safe to show inside a log embed."""
    text = " ".join(str(value or "").split())
    if len(text) > limit:
        text = text[: limit - 1].rstrip() + "…"
    return text.translate(_MARKDOWN)


def code(value: object, limit: int = 80) -> str:
    text = " ".join(str(value or "").split()).replace("`", "'")
    if len(text) > limit:
        text = text[: limit - 1].rstrip() + "…"
    return f"`{text}`"


@dataclass(frozen=True)
class AuditMatch:
    """``status`` is "found", "missing_permission", "not_found" or "unavailable"."""

    status: str
    actor_id: str | None = None
    reason: str | None = None
    action: Mapping[str, Any] = field(default_factory=dict)


Request = Callable[[str], Awaitable[tuple[int, Any]]]


class AuditLogReader:
    def __init__(
        self,
        token: Callable[[], str],
        base: Callable[[], str] | None = None,
        *,
        request: Request | None = None,
        sleep: Callable[[float], Awaitable[Any]] = asyncio.sleep,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._token = token
        self._base = base or (lambda: DEFAULT_API_BASE)
        self._request = request or self._http_request
        self._sleep = sleep
        self._clock = clock
        self._denied_until: dict[str, float] = {}

    async def _http_request(self, server_id: str) -> tuple[int, Any]:
        base = (self._base() or DEFAULT_API_BASE).rstrip("/")
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=10, connect=3)) as session:
            async with session.get(
                f"{base}/servers/{server_id}/audit_logs",
                params={"limit": str(AUDIT_PAGE_SIZE)},
                headers={"X-Bot-Token": self._token()},
            ) as response:
                try:
                    body = await response.json(content_type=None)
                except (aiohttp.ContentTypeError, ValueError):
                    body = None
                return response.status, body

    def permission_known_missing(self, server_id: str) -> bool:
        return self._denied_until.get(server_id, 0.0) > self._clock()

    async def find(
        self,
        server_id: str,
        action_type: str,
        matches: Callable[[Mapping[str, Any]], bool],
        *,
        event_ms: float,
    ) -> AuditMatch:
        if self.permission_known_missing(server_id):
            return AuditMatch("missing_permission")
        for delay in LOOKUP_DELAYS:
            await self._sleep(delay)
            try:
                status, body = await self._request(server_id)
            except Exception:  # noqa: BLE001 - the log entry still goes out without the actor
                logger.warning("audit_log_lookup_failed server_id=%s", server_id, exc_info=True)
                return AuditMatch("unavailable")
            if status == 403 and isinstance(body, dict) and body.get("type") == "MissingPermission":
                self._denied_until[server_id] = self._clock() + PERMISSION_RECHECK_SECONDS
                return AuditMatch("missing_permission")
            if status != 200 or not isinstance(body, dict):
                logger.warning("audit_log_lookup_status server_id=%s status=%s", server_id, status)
                return AuditMatch("unavailable")
            self._denied_until.pop(server_id, None)
            for entry in body.get("audit_logs") or []:
                if not isinstance(entry, dict):
                    continue
                action = entry.get("action")
                if not isinstance(action, dict) or action.get("type") != action_type:
                    continue
                created = ulid_time_ms(entry.get("_id"))
                if created is None or abs(created - event_ms) > MATCH_WINDOW_MS:
                    continue
                if matches(action):
                    actor = str(entry.get("user") or "") or None
                    reason = entry.get("reason")
                    return AuditMatch("found", actor, str(reason) if reason else None, action)
        return AuditMatch("not_found")


def matches_channel_delete(channel_id: str) -> Callable[[Mapping[str, Any]], bool]:
    return lambda action: str(action.get("channel") or "") == channel_id


def matches_channel_order(action: Mapping[str, Any]) -> bool:
    after = action.get("after")
    return isinstance(after, dict) and ("categories" in after or "channels" in after)


def matches_nickname(member_id: str) -> Callable[[Mapping[str, Any]], bool]:
    def check(action: Mapping[str, Any]) -> bool:
        if str(action.get("user") or "") != member_id:
            return False
        before, after = action.get("before"), action.get("after")
        return any(isinstance(part, dict) and "nickname" in part for part in (before, after))

    return check


@dataclass(frozen=True)
class ChannelMove:
    channel_id: str
    from_category: str | None
    to_category: str | None
    from_position: int
    to_position: int


@dataclass(frozen=True)
class CategoryMove:
    title: str
    from_position: int
    to_position: int


def _lis_indices(values: Sequence[int]) -> set[int]:
    """Indices of one longest increasing subsequence: the items that kept their relative order."""
    tails: list[int] = []
    tail_index: list[int] = []
    previous = [-1] * len(values)
    for i, value in enumerate(values):
        low, high = 0, len(tails)
        while low < high:
            middle = (low + high) // 2
            if tails[middle] < value:
                low = middle + 1
            else:
                high = middle
        if low == len(tails):
            tails.append(value)
            tail_index.append(i)
        else:
            tails[low] = value
            tail_index[low] = i
        previous[i] = tail_index[low - 1] if low else -1
    keep: set[int] = set()
    i = tail_index[-1] if tail_index else -1
    while i >= 0:
        keep.add(i)
        i = previous[i]
    return keep


def reordered(before: Sequence[str], after: Sequence[str]) -> list[str]:
    """Items that were dragged to a new place; items only shifted by that drag are left out."""
    before_set = set(before)
    common = [item for item in after if item in before_set]
    common_set = set(common)
    rank = {item: i for i, item in enumerate(item for item in before if item in common_set)}
    keep = _lis_indices([rank[item] for item in common])
    return [item for i, item in enumerate(common) if i not in keep]


Layout = Sequence[tuple[str | None, str | None, Sequence[str]]]


def server_layout(categories: Iterable[Any] | None, channel_ids: Sequence[str]) -> Layout:
    """(category id, title, channel ids) in display order, uncategorised channels first under id None."""
    groups: list[tuple[str | None, str | None, list[str]]] = []
    placed: set[str] = set()
    for category in categories or []:
        channels = [str(channel) for channel in (getattr(category, "channels", None) or [])]
        placed.update(channels)
        groups.append((str(getattr(category, "id", "")), str(getattr(category, "title", "") or ""), channels))
    loose = [str(channel) for channel in channel_ids if str(channel) not in placed]
    return [(None, None, loose), *groups]


def channel_moves(before: Layout, after: Layout) -> tuple[list[ChannelMove], list[CategoryMove]]:
    def where(layout: Layout) -> dict[str, tuple[str | None, str | None, int]]:
        found: dict[str, tuple[str | None, str | None, int]] = {}
        for category_id, title, channels in layout:
            for position, channel in enumerate(channels, start=1):
                found.setdefault(channel, (category_id, title, position))
        return found

    old, new = where(before), where(after)
    moves: list[ChannelMove] = []
    for channel, (category_id, title, position) in new.items():
        if channel in old and old[channel][0] != category_id:
            moves.append(ChannelMove(channel, old[channel][1], title, old[channel][2], position))
    old_groups = {category_id: channels for category_id, _title, channels in before}
    for category_id, title, channels in after:
        stayed = [c for c in channels if c in old and old[c][0] == category_id]
        previous = [c for c in old_groups.get(category_id, []) if c in set(stayed)]
        for channel in reordered(previous, stayed):
            moves.append(ChannelMove(channel, title, title, old[channel][2], new[channel][2]))

    old_categories = [category_id for category_id, _t, _c in before if category_id is not None]
    new_categories = [category_id for category_id, _t, _c in after if category_id is not None]
    titles = {category_id: title for category_id, title, _c in after}
    category_moves = [
        CategoryMove(
            titles.get(category_id) or "",
            old_categories.index(category_id) + 1,
            new_categories.index(category_id) + 1,
        )
        for category_id in reordered(old_categories, new_categories)
    ]
    return moves, category_moves


def describe_moves(moves: Sequence[ChannelMove], category_moves: Sequence[CategoryMove]) -> list[str]:
    def place(title: str | None, position: int) -> str:
        return f"{plain(title) if title is not None else NO_CATEGORY} (position {position})"

    blocks: list[str] = []
    for move in moves:
        if move.from_category == move.to_category:
            blocks.append(
                f"**Channel:** <#{move.channel_id}>\n**Category:** "
                f"{plain(move.to_category) if move.to_category is not None else NO_CATEGORY} "
                f"(position {move.from_position} → {move.to_position})"
            )
        else:
            blocks.append(
                f"**Channel:** <#{move.channel_id}>\n"
                f"**From:** {place(move.from_category, move.from_position)}\n"
                f"**To:** {place(move.to_category, move.to_position)}"
            )
    for move in category_moves:
        blocks.append(f"**Category:** {plain(move.title)} (position {move.from_position} → {move.to_position})")
    return blocks


def nickname_text(value: object, *, known: bool = True) -> str:
    if not known:
        return UNKNOWN_VALUE
    if value is None or str(value) == "":
        return NO_NICKNAME
    return code(value, 64)
