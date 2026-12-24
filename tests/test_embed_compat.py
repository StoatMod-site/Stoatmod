"""Link previews of types stoat.py does not know still reach the bot, and GifBox stills are scanned."""

import unittest
from types import SimpleNamespace

import stoat
from stoat.parser import Parser

from bot import ModerationBot
from embed_compat import GifboxEmbedSpecial, accept_new_embeds


def gifbox(poster="https://cdn.example/poster.webp"):
    # The shape Stoat's January service sends: a video, no image, and the still frame in `special`.
    return {
        "type": "Website", "url": "https://gifbox.me/view/abc", "original_url": "https://gifbox.me/view/abc",
        "special": {"type": "Gifbox", "poster_url": poster}, "title": "GIF", "site_name": "Gifbox",
        "video": {"url": "https://cdn.example/a.mp4", "width": 10, "height": 10},
    }


class EmbedCompatTests(unittest.TestCase):
    def setUp(self):
        self.parser = Parser(state=SimpleNamespace())
        accept_new_embeds(self.parser)
        self.bot = object.__new__(ModerationBot)

    def images(self, *payloads):
        return self.bot._embed_images([self.parser.parse_embed(item) for item in payloads], prefix="append")

    def test_gifbox_still_frame_is_collected_for_scanning(self):
        embed = self.parser.parse_embed(gifbox())
        self.assertIsInstance(embed, stoat.WebsiteEmbed)
        self.assertIsInstance(embed.special, GifboxEmbedSpecial)
        self.assertEqual(self.images(gifbox()), [("append:0:preview", "https://cdn.example/poster.webp")])

    def test_gifbox_without_a_usable_still_is_harmless(self):
        self.assertEqual(self.images(gifbox(None), gifbox("http://cdn.example/p.webp"), gifbox("")), [])

    def test_unknown_special_keeps_the_rest_of_the_preview(self):
        payload = {
            "type": "Website", "special": {"type": "FutureThing"},
            "image": {"url": "https://cdn.example/i.png", "width": 1, "height": 1, "size": "Large"},
        }
        with self.assertLogs("stoat_moderator", "WARNING") as logs:
            self.assertEqual(self.images(payload, payload)[0], ("append:0:preview", "https://cdn.example/i.png"))
        self.assertEqual(len(logs.output), 1)

    def test_unknown_embed_type_does_not_drop_the_others(self):
        with self.assertLogs("stoat_moderator", "WARNING"):
            self.assertEqual(len(self.images({"type": "Hologram"}, gifbox())), 1)

    def test_known_types_are_unchanged(self):
        payload = {"type": "Website", "special": {"type": "YouTube", "id": "x"}}
        self.assertIsInstance(self.parser.parse_embed(payload).special, stoat.YouTubeEmbedSpecial)

    def test_the_bot_installs_it_on_its_own_parser(self):
        client = stoat.Client()
        accept_new_embeds(client.state.parser)
        self.assertIsInstance(client.state.parser.parse_embed(gifbox()).special, GifboxEmbedSpecial)
        with open(__import__("bot").__file__, encoding="utf-8") as source:
            self.assertIn("accept_new_embeds(self.state.parser)", source.read())


if __name__ == "__main__":
    unittest.main()
