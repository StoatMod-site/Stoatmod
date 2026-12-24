"""How a new message is routed: Stoatmod commands, other bots' commands and ordinary messages."""

import inspect
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

import bot as bot_module
from bot import ModerationBot


def message(content, *, attachments=(), embeds=()):
    return SimpleNamespace(
        id="message", content=content, channel_id="channel", author_id="member",
        attachments=list(attachments), embeds=list(embeds),
    )


class MessageDispatchTests(unittest.IsolatedAsyncioTestCase):
    def client(self, *, in_scope=True, moderator=False, spam=False, link=False, join=False, command=True):
        client = SimpleNamespace(
            message_is_in_scope=Mock(return_value=in_scope),
            _message_author_is_moderator=AsyncMock(return_value=moderator),
            handle_spam=AsyncMock(return_value=spam),
            handle_link_filter=AsyncMock(return_value=link),
            handle_join_limits=AsyncMock(return_value=join),
            handle_command=AsyncMock(return_value=command),
            send_command_response=AsyncMock(),
            dispatch_scan=Mock(),
        )
        client._run_command = lambda item: ModerationBot._run_command(client, item)
        return client

    async def process(self, client, content, **extra):
        await ModerationBot.process_message(client, message(content, **extra))

    async def test_commands_run_and_count_once_towards_spam(self):
        client = self.client()
        await self.process(client, "  ~warnings USER")
        client.handle_spam.assert_awaited_once()
        client.handle_command.assert_awaited_once()
        client.dispatch_scan.assert_not_called()

    async def test_a_command_flood_is_stopped_before_the_command_runs(self):
        client = self.client(spam=True)
        await self.process(client, "~help")
        client.handle_command.assert_not_awaited()

    async def test_commands_work_in_excluded_channels_without_spam_action(self):
        client = self.client(in_scope=False, spam=True)
        await self.process(client, "~help")
        client.handle_spam.assert_not_awaited()
        client.handle_command.assert_awaited_once()

    async def test_exempt_moderators_skip_the_spam_check_but_not_the_command(self):
        client = self.client(moderator=True, spam=True)
        await self.process(client, "~warn USER reason")
        client.handle_spam.assert_not_awaited()
        client.handle_command.assert_awaited_once()

    async def test_command_characters_do_not_bypass_moderation(self):
        for content in ("!something hateful", "/something hateful", "~ something hateful", "~~struck~~", "!"):
            with self.subTest(content=content):
                client = self.client()
                await self.process(client, content)
                client.handle_command.assert_not_awaited()
                client.handle_link_filter.assert_awaited_once()
                client.handle_join_limits.assert_awaited_once()
                client.handle_spam.assert_awaited_once()
                client.dispatch_scan.assert_called_once()

    async def test_link_filter_stops_a_prefixed_link(self):
        client = self.client(link=True)
        await self.process(client, "!https://scam.example")
        client.handle_spam.assert_not_awaited()
        client.dispatch_scan.assert_not_called()

    async def test_other_bots_dot_commands_skip_only_the_ai_check(self):
        for content in (".hl add word", ".F"):
            client = self.client()
            await self.process(client, content)
            client.handle_link_filter.assert_awaited_once()
            client.handle_join_limits.assert_awaited_once()
            client.handle_spam.assert_awaited_once()
            client.dispatch_scan.assert_not_called()

    async def test_dot_commands_with_media_and_lookalikes_are_scanned(self):
        client = self.client()
        await self.process(client, ".f", attachments=["image"])
        client.dispatch_scan.assert_called_once()
        client = self.client()
        await self.process(client, ".flag this")
        client.dispatch_scan.assert_called_once()

    async def test_excluded_channels_are_not_moderated(self):
        client = self.client(in_scope=False)
        await self.process(client, "!hello")
        client.handle_link_filter.assert_not_awaited()
        client.dispatch_scan.assert_not_called()

    async def test_a_crashing_command_answers_and_logs_no_message_text(self):
        client = self.client()
        client.handle_command.side_effect = RuntimeError("boom")
        with self.assertLogs("stoat_moderator", "ERROR") as logs:
            await self.process(client, "~warn USER private words")
        self.assertEqual(client.send_command_response.await_args.args[1], "Command failed")
        self.assertIn("command=~warn", logs.output[0])
        self.assertNotIn("private words", "\n".join(logs.output))
        client.dispatch_scan.assert_not_called()

    async def test_a_failed_notice_does_not_raise(self):
        client = self.client()
        client.handle_command.side_effect = RuntimeError("boom")
        client.send_command_response.side_effect = PermissionError("no Send Message")
        with self.assertLogs("stoat_moderator", "ERROR"):
            await self.process(client, "~help")


class StartupHookTests(unittest.TestCase):
    def test_reliability_hooks_stay_connected(self):
        # A full-file deploy once dropped these from production without anything failing.
        source = inspect.getsource(bot_module.main)
        for hook in (
            "AccessWatcher(client)", "access_watcher.start_sweeps()", "start_guard(client.database.connection)",
            "ensure_message_channel_cached(client, message)", '"joined"', '"lost_channel"', '"bot_roles"',
            "client.process_message(message)",
        ):
            self.assertIn(hook, source)


if __name__ == "__main__":
    unittest.main()
