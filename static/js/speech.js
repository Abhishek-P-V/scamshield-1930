/**
 * SpeechEngine Controller
 * Handles Multilingual Speech Recognition (STT) and Speech Synthesis (TTS)
 * for English (en-IN), Kannada (kn-IN), and Malayalam (ml-IN).
 *
 * Works reliably on Desktop AND Mobile Phones (Android Chrome / iOS Safari):
 *   1. FastAPI Backend mode -> /api/tts (Edge Neural Voices + gTTS MP3)
 *   2. Static GitHub Pages mode -> Google TTS MP3 chunks (no-referrer)
 *   3. Browser WebSpeech fallback -> ONLY if the phone actually has a native
 *      voice installed for that language (never lets English OS voice read "99" only!).
 */

class SpeechEngine {
  constructor(onResultCallback, onStateChangeCallback) {
    this.onResult = onResultCallback || (() => {});
    this.onStateChange = onStateChangeCallback || (() => {});
    this.isListening = false;
    this.currentLang = 'en-IN';
    this.currentAudioUrl = null;
    this.speakRequestId = 0;

    // Single reusable Audio element (required for reliable mobile/iOS playback after async)
    this.audioEl = new Audio();
    this.audioEl.preload = 'auto';
    this.audioEl.setAttribute('referrerpolicy', 'no-referrer');
    this.audioEl.playsInline = true;

    this.langMap = {
      en: 'en-IN',
      kn: 'kn-IN',
      ml: 'ml-IN'
    };

    // Unlock audio element synchronously on first user tap on mobile devices
    this._audioUnlocked = false;
    const unlock = () => {
      if (this._audioUnlocked) return;
      this._audioUnlocked = true;
      try {
        // Tiny silent WAV pulse unlocks mobile Safari/Chrome HTMLAudioElement
        this.audioEl.src = 'data:audio/wav;base64,UklGRigAAABXQVZFZm10IBIAAAABAAEARKwAAIhYAQACABAAAABkYXRhAgAAAAEA';
        const p = this.audioEl.play();
        if (p && p.then) {
          p.then(() => { this.audioEl.pause(); }).catch(() => {});
        }
      } catch (e) {}
      document.removeEventListener('touchstart', unlock, true);
      document.removeEventListener('click', unlock, true);
    };
    document.addEventListener('touchstart', unlock, true);
    document.addEventListener('click', unlock, true);

    // Initialize Web Speech Recognition
    const SpeechRecognition = window.SpeechRecognition || window.webkitSpeechRecognition;
    if (SpeechRecognition) {
      this.recognition = new SpeechRecognition();
      this.recognition.continuous = false;
      this.recognition.interimResults = false;
      this.recognition.lang = this.currentLang;

      this.recognition.onstart = () => {
        this.isListening = true;
        this.onStateChange('recording');
      };

      this.recognition.onresult = (event) => {
        const transcript = event.results[0][0].transcript;
        this.isListening = false;
        this.onStateChange('idle');
        this.onResult(transcript);
      };

      this.recognition.onerror = (event) => {
        console.warn('Speech recognition error:', event.error);
        this.isListening = false;
        this.onStateChange('idle');
      };

      this.recognition.onend = () => {
        this.isListening = false;
        this.onStateChange('idle');
      };
    } else {
      console.warn('SpeechRecognition API not supported in this browser.');
      this.recognition = null;
    }
  }

  setLanguage(langCode) {
    const code = (langCode || 'en').toLowerCase();
    this.currentLang = this.langMap[code] || 'en-IN';
    if (this.recognition) {
      this.recognition.lang = this.currentLang;
    }
  }

  toggleListening() {
    if (!this.recognition) {
      alert("Microphone speech recognition is not supported in this browser. Please use Chrome or Edge.");
      return;
    }

    if (this.isListening) {
      this.recognition.stop();
    } else {
      try {
        this.recognition.start();
      } catch (err) {
        console.warn('Recognition start error:', err);
      }
    }
  }

  _splitTextChunks(text, maxLen = 160) {
    const clean = (text || '').replace(/\s+/g, ' ').trim();
    if (!clean) return [];
    const sentences = clean.split(/(?<=[.!?।])\s+/);
    const chunks = [];
    let current = '';

    for (const s of sentences) {
      if ((current + ' ' + s).trim().length <= maxLen) {
        current = (current + ' ' + s).trim();
      } else {
        if (current) chunks.push(current);
        if (s.length <= maxLen) {
          current = s;
        } else {
          // Split overly long sentences by comma or word boundary
          const words = s.split(/\s+/);
          let part = '';
          for (const w of words) {
            if ((part + ' ' + w).trim().length <= maxLen) {
              part = (part + ' ' + w).trim();
            } else {
              if (part) chunks.push(part);
              part = w;
            }
          }
          current = part;
        }
      }
    }
    if (current) chunks.push(current);
    return chunks;
  }

  async _playAudioUrl(url, requestId, revokeAfter = false) {
    return new Promise((resolve, reject) => {
      if (requestId !== this.speakRequestId) {
        if (revokeAfter) URL.revokeObjectURL(url);
        resolve(false);
        return;
      }

      const audio = this.audioEl;
      if (this.currentAudioUrl && this.currentAudioUrl !== url) {
        URL.revokeObjectURL(this.currentAudioUrl);
        this.currentAudioUrl = null;
      }
      if (revokeAfter) this.currentAudioUrl = url;

      const cleanup = () => {
        audio.onended = null;
        audio.onerror = null;
        if (revokeAfter && this.currentAudioUrl === url) {
          URL.revokeObjectURL(url);
          this.currentAudioUrl = null;
        }
      };

      audio.onended = () => {
        cleanup();
        resolve(true);
      };
      audio.onerror = () => {
        cleanup();
        reject(new Error('Audio playback failed'));
      };

      audio.src = url;
      const playPromise = audio.play();
      if (playPromise && playPromise.catch) {
        playPromise.catch((err) => {
          cleanup();
          reject(err);
        });
      }
    });
  }

  async _playGoogleTTSChunks(text, normLang, requestId) {
    const chunks = this._splitTextChunks(text, 160);
    if (chunks.length === 0) return false;

    for (const chunk of chunks) {
      if (requestId !== this.speakRequestId) return true;
      const ttsUrl = `https://translate.google.com/translate_tts?ie=UTF-8&tl=${encodeURIComponent(normLang)}&client=tw-ob&q=${encodeURIComponent(chunk)}`;
      await this._playAudioUrl(ttsUrl, requestId, false);
    }
    return true;
  }

  async speak(text, lang = 'en') {
    this.stopSpeaking();

    if (!text || text.trim() === '') return;

    const normLang = (lang || 'en').toLowerCase().slice(0, 2);
    const requestId = ++this.speakRequestId;

    // 1. FastAPI Backend Mode: Primary Neural TTS (/api/tts)
    if (!window.__IS_STATIC_HOST__) {
      try {
        const response = await fetch('/api/tts', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ text: text.trim(), lang: normLang })
        });

        if (requestId !== this.speakRequestId) return;

        if (response.ok) {
          const blob = await response.blob();
          if (requestId !== this.speakRequestId) return;
          const audioUrl = URL.createObjectURL(blob);
          await this._playAudioUrl(audioUrl, requestId, true);
          return;
        }
      } catch (err) {
        console.warn('Server neural TTS failed, trying cloud TTS fallback:', err);
      }
    }

    if (requestId !== this.speakRequestId) return;

    // 2. GitHub Pages / Fallback Mode: Stream native regional MP3 audio directly via Google TTS
    try {
      await this._playGoogleTTSChunks(text, normLang, requestId);
      return;
    } catch (err) {
      console.warn('Cloud MP3 TTS failed, checking native OS speech voices:', err);
    }

    if (requestId !== this.speakRequestId) return;
    this._fallbackBrowserSpeak(text, normLang);
  }

  _fallbackBrowserSpeak(text, normLang) {
    if (!('speechSynthesis' in window)) {
      console.warn('SpeechSynthesis API not supported in this browser.');
      return;
    }

    const voices = window.speechSynthesis.getVoices() || [];
    const matchingVoice = voices.find(v => v.lang && v.lang.toLowerCase().startsWith(normLang));

    // Prevent an English OS voice from skipping Kannada/Malayalam Unicode & speaking only digits ("99")
    if (normLang !== 'en' && !matchingVoice) {
      console.warn(`No native OS voice installed for '${normLang}'. Skipping speechSynthesis to avoid numbers-only readout.`);
      return;
    }

    const utterance = new SpeechSynthesisUtterance(text);
    const targetCode = this.langMap[normLang] || 'en-IN';
    utterance.lang = targetCode;
    utterance.rate = 0.95;
    utterance.pitch = 1.0;

    if (matchingVoice) {
      utterance.voice = matchingVoice;
    }

    window.speechSynthesis.speak(utterance);
  }

  stopSpeaking() {
    this.speakRequestId++;
    if (this.audioEl) {
      try {
        this.audioEl.onended = null;
        this.audioEl.onerror = null;
        this.audioEl.pause();
        this.audioEl.currentTime = 0;
      } catch (e) {}
    }
    if (this.currentAudioUrl) {
      URL.revokeObjectURL(this.currentAudioUrl);
      this.currentAudioUrl = null;
    }
    if ('speechSynthesis' in window) {
      window.speechSynthesis.cancel();
    }
  }
}
