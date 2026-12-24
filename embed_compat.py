"""Accept link previews that are newer than the installed stoat.py.

stoat.py looks each preview's type up in a fixed table and raises KeyError for a type it does not know. The
whole gateway event is then dropped: when Stoat added the "Gifbox" type, the bot never received GifBox previews,
so their pictures were never scanned.

`accept_new_embeds` teaches a parser the Gifbox type and makes any other unknown type parse as an empty one, so
the rest of the preview (its picture, for example) still arrives.
"""

from __future__ import annotations

import logging
from collections.abc import Callable
from typing import Any

from stoat.embed import BaseEmbedSpecial

logger = logging.getLogger("stoat_moderator")


class GifboxEmbedSpecial(BaseEmbedSpecial):
    """A GifBox GIF. Stoat sends it as a video with no picture; `poster_url` is its still frame."""

    __slots__ = ("poster_url",)

    def __init__(self, poster_url: str | None) -> None:
        self.poster_url = poster_url

    def to_dict(self) -> dict[str, Any]:
        return {"type": "Gifbox", "poster_url": self.poster_url}


class _Parsers(dict):
    """A parser table that uses `fallback` for unknown types and logs each unknown type once."""

    def __init__(self, known: dict[str, Callable], fallback: Callable, kind: str) -> None:
        super().__init__(known)
        self._fallback = fallback
        self._kind = kind

    def __missing__(self, name: str) -> Callable:
        logger.warning("unknown_embed_type kind=%s type=%s", self._kind, str(name)[:40])
        self[name] = self._fallback
        return self._fallback


def accept_new_embeds(parser: Any) -> None:
    """Make a stoat.py parser accept Gifbox previews and preview types it does not know."""
    specials = dict(parser._embed_special_parsers)
    specials.setdefault("Gifbox", lambda payload: GifboxEmbedSpecial(payload.get("poster_url")))
    parser._embed_special_parsers = _Parsers(specials, parser.parse_none_embed_special, "special")
    parser._embed_parsers = _Parsers(parser._embed_parsers, parser.parse_none_embed, "embed")


def preview_picture_url(embed: Any) -> str | None:
    """The https picture a website preview shows in the channel: its image, or a GIF's still frame."""
    for url in (
        getattr(getattr(embed, "image", None), "url", None),
        getattr(getattr(embed, "special", None), "poster_url", None),
    ):
        if isinstance(url, str) and url.startswith("https://"):
            return url
    return None
