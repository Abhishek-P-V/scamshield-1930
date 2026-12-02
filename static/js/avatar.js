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
        normal: "Security Core Online • Standing By",
        analyzing: "Analyzing Threat Vector...",
        critical: "CRITICAL: Malicious Threat Detected!"
      },
      kn: {
        normal: "ಭದ್ರತಾ ವ್ಯವಸ್ಥೆ ಸಕ್ರಿಯವಾಗಿದೆ • ಸನ್ನದ್ಧವಾಗಿದೆ",
        analyzing: "ಬೆದರಿಕೆ ಮಾದರಿ ಪರಿಶೀಲಿಸಲಾಗುತ್ತಿದೆ...",
        critical: "ತೀವ್ರ ಎಚ್ಚರಿಕೆ: ಅಪಾಯಕಾರಿ ವಂಚನೆ ಪತ್ತೆಯಾಗಿದೆ!"
      },
      ml: {
        normal: "സുരക്ഷാ സംവിധാനം സജീവം • തയ്യാറാണ്",
        analyzing: "ഭീഷണി വിശകലനം ചെയ്യുന്നു...",
        critical: "മുന്നറിയിപ്പ്: ഉയർന്ന അപകടസാധ്യതയുള്ള തട്ടിപ്പ്!"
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
    }

    if (!this.sphere) return;

    // Reset all animation/state classes
    this.sphere.classList.remove('watson-analyzing', 'watson-critical', 'watson-normal');

    if (state === 'critical') {
      this.sphere.classList.add('watson-critical');
      this.sphere.style.borderColor = 'var(--cds-support-error, #da1e28)';
      this.sphere.style.boxShadow = '0 0 24px rgba(218, 30, 40, 0.4)';
    } else if (state === 'analyzing') {
      this.sphere.classList.add('watson-analyzing');
      this.sphere.style.borderColor = 'var(--ibm-blue-60, #0f62fe)';
      this.sphere.style.boxShadow = '0 0 20px rgba(15, 98, 254, 0.35)';
    } else {
      this.sphere.classList.add('watson-normal');
      this.sphere.style.borderColor = 'var(--cds-support-success, #24a148)';
      this.sphere.style.boxShadow = '0 0 16px rgba(36, 161, 72, 0.25)';
    }
  }
}
