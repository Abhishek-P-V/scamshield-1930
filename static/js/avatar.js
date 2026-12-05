/**
 * AIAvatar Controller
 * Controls dynamic states (normal, analyzing, critical) and status labels
 * for the IBM Watson Holographic Avatar.
 */

class AIAvatar {
  constructor(sphereId, labelId) {
    this.sphere = document.getElementById(sphereId);
    this.label = document.getElementById(labelId);
    this.currentState = 'normal';

    this.statusMessages = {
      en: {
        normal: "Ready • Listening or Ask Anything",
        analyzing: "Checking...",
        critical: "Alert: Threat Detected"
      },
      kn: {
        normal: "ಸಿದ್ಧವಾಗಿದೆ • ಪ್ರಶ್ನೆ ಕೇಳಿ",
        analyzing: "ಪರಿಶೀಲಿಸಲಾಗುತ್ತಿದೆ...",
        critical: "ಎಚ್ಚರಿಕೆ: ವಂಚನೆ ಪತ್ತೆಯಾಗಿದೆ"
      },
      ml: {
        normal: "തയ്യാറാണ് • ചോദിക്കാം",
        analyzing: "പരിശോധിക്കുന്നു...",
        critical: "മുന്നറിയിപ്പ്: തട്ടിപ്പ് കണ്ടെത്തി"
      }
    };
  }

  setState(state, lang = 'en') {
    this.currentState = state;
    const l = lang.toLowerCase();
    const langMsgs = this.statusMessages[l] || this.statusMessages['en'];
    const msg = langMsgs[state] || langMsgs['normal'];

    if (this.label) {
      this.label.innerText = msg;
      this.label.style.color =
        state === 'critical' ? 'var(--cds-support-error)' :
        state === 'analyzing' ? 'var(--ibm-blue-60)' : 'var(--cds-support-success)';
    }

    if (!this.sphere) return;

    this.sphere.classList.remove('normal', 'analyzing', 'critical');
    if (state === 'critical') {
      this.sphere.classList.add('critical');
    } else if (state === 'analyzing') {
      this.sphere.classList.add('analyzing');
    } else {
      this.sphere.classList.add('normal');
    }
  }
}
