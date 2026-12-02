/**
 * SpeechEngine Controller
 * Handles Multilingual Speech Recognition (STT) and Speech Synthesis (TTS)
 * for English (en-IN), Kannada (kn-IN), and Malayalam (ml-IN).
 *
 * Uses backend neural TTS (/api/tts) for accurate pronunciation in Kannada,
 * Malayalam, and English (avoiding Windows SAPI falling back to numbers-only
 * when regional OS voices are not installed), with automatic browser fallback.
 */

class SpeechEngine {
  constructor(onResultCallback, onStateChangeCallback) {
    this.onResult = onResultCallback || (() => {});
    this.onStateChange = onStateChangeCallback || (() => {});
    this.isListening = false;
    this.currentLang = 'en-IN';
    this.currentAudio = null;
    this.currentAudioUrl = null;
    this.speakRequestId = 0;

    this.langMap = {
      en: 'en-IN',
      kn: 'kn-IN',
      ml: 'ml-IN'
    };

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

  async speak(text, lang = 'en') {
    this.stopSpeaking();

    if (!text || text.trim() === '') return;

    const normLang = (lang || 'en').toLowerCase().slice(0, 2);
    const requestId = ++this.speakRequestId;

    if (window.__IS_STATIC_HOST__) {
      this._fallbackBrowserSpeak(text, normLang);
      return;
    }

    // Primary: Backend Neural TTS (/api/tts) for accurate Kannada, Malayalam & English voice
    try {
      const response = await fetch('/api/tts', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ text: text.trim(), lang: normLang })
      });

      // Abort if user triggered newer speech before response arrived
      if (requestId !== this.speakRequestId) return;

      if (response.ok) {
        const blob = await response.blob();
        if (requestId !== this.speakRequestId) return;

        const audioUrl = URL.createObjectURL(blob);
        const audio = new Audio(audioUrl);
        this.currentAudio = audio;
        this.currentAudioUrl = audioUrl;

        const cleanup = () => {
          if (this.currentAudioUrl === audioUrl) {
            URL.revokeObjectURL(audioUrl);
            this.currentAudioUrl = null;
            this.currentAudio = null;
          }
        };
        audio.onended = cleanup;
        audio.onerror = cleanup;

        await audio.play();
        return;
      }
    } catch (err) {
      console.warn('Server neural TTS failed, checking browser voice fallback:', err);
    }

    if (requestId !== this.speakRequestId) return;
    this._fallbackBrowserSpeak(text, normLang);
  }

  _fallbackBrowserSpeak(text, normLang) {
    if (!('speechSynthesis' in window)) {
      console.warn('SpeechSynthesis API not supported in this browser.');
      return;
    }

    const utterance = new SpeechSynthesisUtterance(text);
    const targetCode = this.langMap[normLang] || 'en-IN';
    utterance.lang = targetCode;
    utterance.rate = 0.95;
    utterance.pitch = 1.0;

    const voices = window.speechSynthesis.getVoices();
    const matchingVoice = voices.find(v => v.lang === targetCode || v.lang.startsWith(targetCode.slice(0, 2)));
    if (matchingVoice) {
      utterance.voice = matchingVoice;
    }

    window.speechSynthesis.speak(utterance);
  }

  stopSpeaking() {
    this.speakRequestId++;
    if (this.currentAudio) {
      try {
        this.currentAudio.pause();
        this.currentAudio.currentTime = 0;
      } catch (e) {}
      this.currentAudio = null;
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
