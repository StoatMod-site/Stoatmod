import asyncio
import time
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import stoat

from bot import SERVER_PERMISSION_REQUIREMENTS, ModerationBot
from localization import localize_delivery
from server_change_logs import (
    ACTOR_NEEDS_PERMISSION,
    ACTOR_NOT_FOUND,
    AuditLogReader,
    channel_moves,
    describe_moves,
    has_view_audit_logs,
    reordered,
    server_layout,
    ulid_time_ms,
)

_CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
EVENT_MS = 1_796_000_000_000


def ulid_at(ms: int, suffix: str = "0" * 16) -> str:
    chars = []
    for _ in range(10):
        chars.append(_CROCKFORD[ms % 32])
        ms //= 32
    return "".join(reversed(chars)) + suffix


def category(category_id, title, channels):
    return SimpleNamespace(id=category_id, title=title, channels=list(channels))


def reader_with(responses, clock=lambda: 1000.0):
    calls = []

    async def request(server_id):
        calls.append(server_id)
        response = responses[min(len(calls), len(responses)) - 1]
        if isinstance(response, Exception):
            raise response
        return response

    reader = AuditLogReader(lambda: "token", request=request, sleep=AsyncMock(), clock=clock)
    return reader, calls


def page(*entries):
    return 200, {"audit_logs": list(entries), "users": [], "members": []}


def entry(action, *, user="moderator", ms=EVENT_MS, reason=None):
    return {"_id": ulid_at(ms), "server": "server", "user": user, "reason": reason, "action": action}


class UlidAndOrderTests(unittest.TestCase):
    def test_ulid_time_matches_the_spec_example(self) -> None:
        self.assertEqual(ulid_time_ms("01ARYZ6S41TSV4RRFFQ69G5FAV"), 1469918176385)
        self.assertEqual(ulid_time_ms(ulid_at(EVENT_MS)), EVENT_MS)
        self.assertIsNone(ulid_time_ms("not-a-ulid"))

    def test_only_the_dragged_item_counts_as_reordered(self) -> None:
        self.assertEqual(reordered(["a", "b", "c", "d"], ["b", "c", "a", "d"]), ["a"])
        self.assertEqual(reordered(["a", "b", "c", "d"], ["a", "d", "b", "c"]), ["d"])
        self.assertEqual(reordered(["a", "b"], ["a", "b"]), [])
        # New and removed items are not moves.
        self.assertEqual(reordered(["a", "b"], ["new", "a"]), [])


class ChannelMoveTests(unittest.TestCase):
    def test_move_between_categories_and_within_one(self) -> None:
        before = server_layout(
            [category("c1", "Text", ["a", "b", "c"]), category("c2", "Voice", ["v"])], ["loose", "a", "b", "c", "v"]
        )
        after = server_layout(
            [category("c1", "Text", ["c", "a"]), category("c2", "Voice", ["v", "b"])], ["loose", "a", "b", "c", "v"]
        )
        moves, category_moves = channel_moves(before, after)
        summary = {(m.channel_id, m.from_category, m.to_category, m.from_position, m.to_position) for m in moves}
        self.assertEqual(summary, {("b", "Text", "Voice", 2, 2), ("c", "Text", "Text", 3, 1)})
        self.assertEqual(category_moves, [])

    def test_category_reorder_and_created_or_deleted_channels(self) -> None:
        before = server_layout([category("c1", "One", ["a"]), category("c2", "Two", ["gone"])], [])
        after = server_layout([category("c2", "Two", ["new"]), category("c1", "One", ["a"])], [])
        moves, category_moves = channel_moves(before, after)
        self.assertEqual(moves, [])
        self.assertEqual([(m.title, m.from_position, m.to_position) for m in category_moves], [("Two", 2, 1)])

    def test_moving_out_of_a_category_and_text_formatting(self) -> None:
        before = server_layout([category("c1", "Te*xt", ["a"])], ["a"])
        after = server_layout([category("c1", "Te*xt", [])], ["a"])
        moves, category_moves = channel_moves(before, after)
        text = "\n\n".join(describe_moves(moves, category_moves))
        self.assertEqual(
            text, "**Channel:** <#a>\n**From:** Te\\*xt (position 1)\n**To:** No category (position 1)"
        )


class AuditLogReaderTests(unittest.TestCase):
    def test_finds_the_matching_recent_entry(self) -> None:
        old = entry({"type": "ChannelDelete", "channel": "chan", "name": "old"}, user="someone", ms=EVENT_MS - 600_000)
        other = entry({"type": "ChannelDelete", "channel": "other", "name": "x"}, user="else")
        match = entry({"type": "ChannelDelete", "channel": "chan", "name": "general"}, reason="cleanup")
        reader, calls = reader_with([page(other, old, match)])
        result = asyncio.run(
            reader.find("server", "ChannelDelete", lambda a: a.get("channel") == "chan", event_ms=EVENT_MS)
        )
        self.assertEqual((result.status, result.actor_id, result.reason), ("found", "moderator", "cleanup"))
        self.assertEqual(result.action["name"], "general")
        self.assertEqual(calls, ["server"])

    def test_retries_once_then_reports_not_found(self) -> None:
        reader, calls = reader_with([page(), page()])
        result = asyncio.run(reader.find("server", "MemberEdit", lambda a: True, event_ms=EVENT_MS))
        self.assertEqual(result.status, "not_found")
        self.assertEqual(len(calls), 2)

    def test_missing_permission_is_remembered_for_a_while(self) -> None:
        now = [1000.0]
        reader, calls = reader_with(
            [(403, {"type": "MissingPermission", "permission": "ViewAuditLogs"})], clock=lambda: now[0]
        )
        first = asyncio.run(reader.find("server", "ServerEdit", lambda a: True, event_ms=EVENT_MS))
        second = asyncio.run(reader.find("server", "ServerEdit", lambda a: True, event_ms=EVENT_MS))
        self.assertEqual((first.status, second.status), ("missing_permission", "missing_permission"))
        self.assertEqual(len(calls), 1)
        now[0] += 601
        asyncio.run(reader.find("server", "ServerEdit", lambda a: True, event_ms=EVENT_MS))
        self.assertEqual(len(calls), 2)

    def test_errors_do_not_raise(self) -> None:
        reader, _calls = reader_with([(500, None)])
        self.assertEqual(asyncio.run(reader.find("s", "X", lambda a: True, event_ms=EVENT_MS)).status, "unavailable")
        reader, _calls = reader_with([OSError("down")])
        self.assertEqual(asyncio.run(reader.find("s", "X", lambda a: True, event_ms=EVENT_MS)).status, "unavailable")


def make_bot(responses):
    bot = object.__new__(ModerationBot)
    bot._audit_log_reader, bot.audit_calls = reader_with(responses)
    bot.database = SimpleNamespace(get_log_channel=Mock(return_value="log-channel"))
    bot.send_log = AsyncMock()
    names = {"moderator": "Mod#0001", "member": "Member#0002"}
    bot._resolve_user_tag = AsyncMock(side_effect=lambda user_id, *args: names.get(user_id, user_id))
    return bot


class BotChangeLogTests(unittest.TestCase):
    def test_nickname_change_names_the_moderator(self) -> None:
        bot = make_bot([page(entry({
            "type": "MemberEdit", "user": "member", "before": {"nickname": "Old"}, "after": {"nickname": "New"},
        }))])
        asyncio.run(bot._log_nickname_change(
            "server", "member", None, "Old", "New", previous_known=True, event_ms=EVENT_MS
        ))
        server_id, title, description = bot.send_log.await_args.args
        self.assertEqual((server_id, title), ("server", "Nickname changed"))
        self.assertEqual(description, (
            "**Member:** `Member#0002`\n**Before:** `Old`\n**After:** `New`\n**Changed by:** `Mod#0001`"
        ))

    def test_nickname_removed_by_the_member_without_audit_permission(self) -> None:
        bot = make_bot([(403, {"type": "MissingPermission", "permission": "ViewAuditLogs"})])
        asyncio.run(bot._log_nickname_change(
            "server", "member", None, "Old", None, previous_known=True, event_ms=EVENT_MS
        ))
        description = bot.send_log.await_args.args[2]
        self.assertIn("**After:** (no nickname)", description)
        self.assertIn(f"**Changed by:** {ACTOR_NEEDS_PERMISSION}", description)

    def test_own_nickname_change_says_the_member_themselves(self) -> None:
        bot = make_bot([page(entry({
            "type": "MemberEdit", "user": "member", "before": {}, "after": {"nickname": "Me"},
        }, user="member"))])
        asyncio.run(bot._log_nickname_change(
            "server", "member", None, None, "Me", previous_known=False, event_ms=EVENT_MS
        ))
        description = bot.send_log.await_args.args[2]
        self.assertIn("**Before:** (unknown)", description)
        self.assertIn("**Changed by:** the member themselves", description)

    def test_channel_deleted_log(self) -> None:
        bot = make_bot([page(entry({"type": "ChannelDelete", "channel": "chan", "name": "general"}))])
        asyncio.run(bot._log_channel_deleted("server", "chan", "general", "Text", EVENT_MS))
        self.assertEqual(bot.send_log.await_args.args[1:], (
            "Channel deleted",
            "**Channel:** `#general`\n**Category:** `Text`\n**Deleted by:** `Mod#0001`",
        ))
        self.assertEqual(bot.send_log.await_args.kwargs, {"color": "#ED4245"})

    def test_deleting_the_log_channel_posts_nothing(self) -> None:
        bot = make_bot([page()])
        asyncio.run(bot._log_channel_deleted("server", "log-channel", "logs", None, EVENT_MS))
        bot.send_log.assert_not_awaited()
        self.assertEqual(bot.audit_calls, [])

    def test_server_update_with_a_moved_channel_logs_who_moved_it(self) -> None:
        # The handler stamps the event with the real time, so the audit record must be recent too.
        bot = make_bot([page(entry(
            {"type": "ServerEdit", "before": {}, "after": {"categories": []}}, ms=int(time.time() * 1000)
        ))])
        before = SimpleNamespace(categories=[category("c1", "Text", ["a", "b"])], channel_ids=["a", "b"])
        after = SimpleNamespace(categories=[category("c1", "Text", ["b", "a"])], channel_ids=["a", "b"])
        event = SimpleNamespace(
            server=SimpleNamespace(id="server", internal_categories=[], channel_ids=stoat.UNDEFINED),
            before=before, after=after,
        )

        async def run():
            bot._log_channel_order_change(event)
            await asyncio.gather(*bot._change_log_tasks)

        asyncio.run(run())
        server_id, title, description = bot.send_log.await_args.args
        self.assertEqual((server_id, title), ("server", "Channel moved"))
        self.assertIn("(position 2 → 1)", description)
        self.assertTrue(description.endswith("**Moved by:** `Mod#0001`"))

    def test_server_update_without_layout_changes_posts_nothing(self) -> None:
        bot = make_bot([page()])
        event = SimpleNamespace(
            server=SimpleNamespace(id="server", internal_categories=stoat.UNDEFINED, channel_ids=stoat.UNDEFINED),
            before=None, after=None,
        )
        bot._log_channel_order_change(event)
        self.assertFalse(getattr(bot, "_change_log_tasks", set()))
        # A malformed event must never raise into the server update handler.
        bot._log_channel_order_change(SimpleNamespace())

    def test_channel_delete_handler_queues_the_log_and_keeps_cleanup(self) -> None:
        bot = make_bot([page(entry(
            {"type": "ChannelDelete", "channel": "chan", "name": "general"}, ms=int(time.time() * 1000)
        ))])
        bot.fetch_channel = AsyncMock(side_effect=stoat.NotFound(SimpleNamespace(status=404), {"type": "NotFound"}))
        bot.database.remove_deleted_channel_reference = Mock(return_value=False)
        bot.get_server = Mock(return_value=SimpleNamespace(categories=[category("c1", "Text", ["chan"])]))
        event = SimpleNamespace(channel_id="chan", channel=SimpleNamespace(server_id="server", name="general"))

        async def run():
            await bot.handle_channel_delete(event)
            await asyncio.gather(*bot._change_log_tasks)

        asyncio.run(run())
        bot.database.remove_deleted_channel_reference.assert_called_once_with("server", "chan")
        self.assertIn("**Category:** `Text`", bot.send_log.await_args.args[2])
        self.assertIn("**Deleted by:** `Mod#0001`", bot.send_log.await_args.args[2])

    def test_nickname_handler_logs_even_when_nickname_protection_is_off(self) -> None:
        bot = make_bot([page(entry({
            "type": "MemberEdit", "user": "member", "before": {"nickname": "Old"}, "after": {"nickname": "New"},
        }, ms=int(time.time() * 1000)))])
        bot._state = SimpleNamespace(my_id="bot")
        bot._nickname_reset_suppressions = set()
        member = SimpleNamespace(id="member", get_user=Mock(return_value=None))
        bot.get_server = Mock(return_value=SimpleNamespace(get_member=Mock(return_value=member)))
        bot.database.get_nickname_protection = Mock(return_value=False)
        event = SimpleNamespace(
            member=SimpleNamespace(server_id="server", id="member", nick="New"),
            after=member,
            before=SimpleNamespace(nick="Old"),
        )

        async def run():
            await bot.handle_member_nickname_update(event)
            await asyncio.gather(*bot._change_log_tasks)

        asyncio.run(run())
        description = bot.send_log.await_args.args[2]
        self.assertIn("**Before:** `Old`\n**After:** `New`\n**Changed by:** `Mod#0001`", description)

    def test_stoatmods_own_nickname_reset_is_not_logged(self) -> None:
        bot = make_bot([page()])
        bot._nickname_reset_suppressions = {("server", "member")}
        event = SimpleNamespace(member=SimpleNamespace(server_id="server", id="member", nick="safe"))
        asyncio.run(bot.handle_member_nickname_update(event))
        self.assertFalse(getattr(bot, "_change_log_tasks", set()))

    def test_lost_access_is_not_logged_as_a_deletion(self) -> None:
        bot = make_bot([page()])
        bot.fetch_channel = AsyncMock(side_effect=stoat.Forbidden(SimpleNamespace(status=403), {"type": "Forbidden"}))
        event = SimpleNamespace(channel_id="chan", channel=SimpleNamespace(server_id="server", name="general"))
        asyncio.run(bot.handle_channel_delete(event))
        self.assertFalse(getattr(bot, "_change_log_tasks", set()))
        bot.send_log.assert_not_awaited()


AUDIT_BIT = 1 << 40


def role(role_id, rank, allow=0, deny=0):
    return SimpleNamespace(
        id=role_id,
        rank=rank,
        permissions=stoat.PermissionOverride(allow=stoat.Permissions(allow), deny=stoat.Permissions(deny)),
    )


def setup_bot():
    bot = object.__new__(ModerationBot)
    bot._state = SimpleNamespace(my_id="bot")
    bot.moderation_settings = SimpleNamespace(dashboard_url="https://dashboard.example")
    bot.database = SimpleNamespace(
        get_dashboard_overview=Mock(return_value={"permission_audit": {"inaccessible_channels": []}}),
        get_log_channel=Mock(return_value="mod-log"),
        list_auto_roles=Mock(return_value=[]),
    )
    return bot


def setup_server(member, roles, default=0):
    required = {name: True for name, _label, _impact in SERVER_PERMISSION_REQUIREMENTS}
    log_channel = SimpleNamespace(
        id="mod-log",
        permissions_for=Mock(return_value=SimpleNamespace(view_channel=True, send_messages=True, send_embeds=True)),
    )
    return SimpleNamespace(
        id="server",
        owner_id="owner",
        raw_default_permissions=default,
        roles={item.id: item for item in roles},
        channels=[],
        get_member=Mock(return_value=member),
        get_channel=Mock(return_value=log_channel),
        permissions_for=Mock(return_value=SimpleNamespace(**required)),
    )


class ViewAuditLogsPermissionTests(unittest.TestCase):
    def test_a_role_granting_it_counts(self) -> None:
        member = SimpleNamespace(id="bot", role_ids=["mods"])
        server = SimpleNamespace(owner_id="owner", raw_default_permissions=0, roles={"mods": role("mods", 3, allow=AUDIT_BIT | 1)})
        self.assertTrue(has_view_audit_logs(server, member))

    def test_a_higher_role_overrides_a_lower_one(self) -> None:
        low_allows = [role("low", 9, allow=AUDIT_BIT), role("high", 1, deny=AUDIT_BIT)]
        low_denies = [role("low", 9, deny=AUDIT_BIT), role("high", 1, allow=AUDIT_BIT)]
        member = SimpleNamespace(id="bot", role_ids=["low", "high"])
        denied = SimpleNamespace(owner_id="owner", raw_default_permissions=0, roles={r.id: r for r in low_allows})
        allowed = SimpleNamespace(owner_id="owner", raw_default_permissions=0, roles={r.id: r for r in low_denies})
        self.assertFalse(has_view_audit_logs(denied, member))
        self.assertTrue(has_view_audit_logs(allowed, member))

    def test_default_permissions_owner_and_nothing(self) -> None:
        member = SimpleNamespace(id="bot", role_ids=[])
        self.assertTrue(has_view_audit_logs(SimpleNamespace(owner_id="owner", raw_default_permissions=AUDIT_BIT, roles={}), member))
        self.assertTrue(has_view_audit_logs(SimpleNamespace(owner_id="bot", raw_default_permissions=0, roles={}), member))
        self.assertFalse(has_view_audit_logs(SimpleNamespace(owner_id="owner", raw_default_permissions=0, roles={}), member))
        self.assertFalse(has_view_audit_logs(SimpleNamespace(), object()))

    def test_setup_lists_it_without_counting_it_as_an_issue(self) -> None:
        member = SimpleNamespace(id="bot", top_role=None, role_ids=["mods"])
        missing = asyncio.run(setup_bot()._setup_audit_description(setup_server(member, [role("mods", 3)])))
        self.assertIn("Setup looks ready.", missing)
        self.assertIn("**Optional permissions**\nℹ️ View Audit Logs — optional: give it so Stoatmod can show who", missing)
        granted = asyncio.run(
            setup_bot()._setup_audit_description(setup_server(member, [role("mods", 3, allow=AUDIT_BIT)]))
        )
        self.assertIn("**Optional permissions**\n✅ View Audit Logs\n", granted)

    def test_dashboard_audit_keeps_it_out_of_the_required_list(self) -> None:
        member = SimpleNamespace(id="bot", role_ids=["mods"])
        bot = setup_bot()
        audit = bot._dashboard_permission_audit(setup_server(member, [role("mods", 3)]), bot_member=member)
        self.assertEqual(audit["missing_count"], 0)
        self.assertEqual(len(audit["permissions"]), len(SERVER_PERMISSION_REQUIREMENTS))
        self.assertNotIn("view_audit_logs", [item["name"] for item in audit["permissions"]])
        self.assertEqual(
            audit["optional_permissions"],
            [{
                "name": "view_audit_logs",
                "label": "View Audit Logs",
                "impact": "show who moved or deleted channels and changed nicknames in the log channel",
                "granted": False,
            }],
        )
        granted = bot._dashboard_permission_audit(
            setup_server(member, [role("mods", 3, allow=AUDIT_BIT)]), bot_member=member
        )
        self.assertTrue(granted["optional_permissions"][0]["granted"])


class TranslationTests(unittest.TestCase):
    def test_new_log_text_is_translated(self) -> None:
        description = (
            "**Member:** `x`\n**Before:** (no nickname)\n**After:** `y`\n"
            f"**Changed by:** {ACTOR_NOT_FOUND}"
        )
        for locale, title in (("fr", "Surnom modifié"), ("pt", "Alcunha alterada"), ("es", "Apodo cambiado")):
            translated_title, translated = localize_delivery(locale, "Nickname changed", description)
            self.assertEqual(translated_title, title)
            self.assertNotIn("Changed by", translated)
            self.assertNotIn("not found", translated)
            self.assertNotIn("no nickname", translated)
        _title, moved = localize_delivery("es", "Channels moved", "**From:** No category (position 2)")
        self.assertEqual(moved, "**De:** Sin categoría (posición 2)")


if __name__ == "__main__":
    unittest.main()
