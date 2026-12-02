"""
Multilingual Neural Text-to-Speech (TTS) Engine
Synthesizes natural speech audio (MP3) in English, Kannada, and Malayalam
so browsers without native regional OS voices (especially Kannada & Malayalam
on Windows) speak full regional sentences cleanly instead of skipping characters.
"""
import asyncio
import io
from collections import OrderedDict
from typing import Tuple

import edge_tts
from gtts import gTTS

VOICE_MAP = {
    "en": "en-IN-NeerjaNeural",
    "kn": "kn-IN-SapnaNeural",
    "ml": "ml-IN-SobhanaNeural",
}

GTTS_LANG_MAP = {
    "en": "en",
    "kn": "kn",
    "ml": "ml",
}


class MultilingualTTSEngine:
    def __init__(self, max_cache_size: int = 64):
        self._cache: OrderedDict[Tuple[str, str], bytes] = OrderedDict()
        self._max_cache_size = max_cache_size

    def _normalize_lang(self, lang: str) -> str:
        code = (lang or "en").strip().lower()[:2]
        return code if code in VOICE_MAP else "en"

    async def synthesize_mp3(self, text: str, lang: str = "en") -> bytes:
        """Synthesize text to MP3 bytes using Edge Neural TTS with gTTS fallback."""
        clean_text = (text or "").strip()
        if not clean_text:
            raise ValueError("Text for TTS synthesis cannot be empty.")

        norm_lang = self._normalize_lang(lang)
        cache_key = (norm_lang, clean_text)

        if cache_key in self._cache:
            self._cache.move_to_end(cache_key)
            return self._cache[cache_key]

        audio_bytes = b""

        # Primary: Microsoft Edge Neural Indian Voices (natural regional pronunciation)
        try:
            voice = VOICE_MAP[norm_lang]
            audio_bytes = await asyncio.wait_for(
                self._synthesize_edge_tts(clean_text, voice),
                timeout=8.0,
            )
        except Exception as edge_err:
            print(f"Edge TTS fallback triggered ({norm_lang}): {edge_err}")

        # Fallback: Google Text-to-Speech (gTTS)
        if not audio_bytes:
            audio_bytes = await asyncio.to_thread(
                self._synthesize_gtts, clean_text, GTTS_LANG_MAP[norm_lang]
            )

        if not audio_bytes:
            raise RuntimeError("TTS synthesis failed on all providers.")

        self._cache[cache_key] = audio_bytes
        if len(self._cache) > self._max_cache_size:
            self._cache.popitem(last=False)

        return audio_bytes

    async def _synthesize_edge_tts(self, text: str, voice: str) -> bytes:
        comm = edge_tts.Communicate(text, voice)
        buf = io.BytesIO()
        async for chunk in comm.stream():
            if chunk.get("type") == "audio":
                buf.write(chunk["data"])
        return buf.getvalue()

    def _synthesize_gtts(self, text: str, lang_code: str) -> bytes:
        tts = gTTS(text=text, lang=lang_code)
        buf = io.BytesIO()
        tts.write_to_fp(buf)
        return buf.getvalue()


_tts_engine = None


def get_tts_engine() -> MultilingualTTSEngine:
    global _tts_engine
    if _tts_engine is None:
        _tts_engine = MultilingualTTSEngine()
    return _tts_engine
