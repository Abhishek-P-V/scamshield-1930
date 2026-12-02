/**
 * Dashboard Controller
 * Multilingual Cybersecurity Assistant: Scam Detection & Cyber Incident Guidance
 */

document.addEventListener('DOMContentLoaded', () => {
  const avatar = new AIAvatar('avatarSphere', 'avatarStatusLabel');
  let currentLang = 'en';

  // =========================================================================
  // Role-Based Authentication & Session Management
  // =========================================================================
  const TOKEN_KEY = 'scamshield_auth_token';
  let currentUser = null;
  let pollingTimer = null;

  function getAuthToken() {
    return localStorage.getItem(TOKEN_KEY) || '';
  }

  function setAuthToken(token) {
    if (token) {
      localStorage.setItem(TOKEN_KEY, token);
    } else {
      localStorage.removeItem(TOKEN_KEY);
    }
  }

  async function authFetch(url, options = {}) {
    const token = getAuthToken();
    const headers = Object.assign({}, options.headers || {});
    if (token) {
      headers['Authorization'] = `Bearer ${token}`;
    }
    const res = await fetch(url, Object.assign({}, options, { headers }));
    if (res.status === 401) {
      showLoginGate('Session expired or authentication required. Please sign in.');
      throw new Error('Unauthorized');
    }
    return res;
  }

  function showAuthError(msg) {
    const box = document.getElementById('authErrorBox');
    if (!box) return;
    if (msg) {
      box.innerText = msg;
      box.style.display = 'block';
    } else {
      box.style.display = 'none';
    }
  }

  function showLoginGate(errorMsg = '') {
    currentUser = null;
    setAuthToken('');
    if (pollingTimer) {
      clearInterval(pollingTimer);
      pollingTimer = null;
    }
    document.getElementById('loginOverlay').style.display = 'flex';
    document.getElementById('userRolePill').style.display = 'none';
    document.getElementById('btnOpenAdminModal').style.display = 'none';
    document.getElementById('btnShowMetricsModal').style.display = 'none';
    document.getElementById('btnLogout').style.display = 'none';
    showAuthError(errorMsg);
  }

  function applyRolePermissions(user) {
    currentUser = user;
    document.getElementById('loginOverlay').style.display = 'none';
    showAuthError('');

    const role = (user.role || 'citizen').toLowerCase();
    const rolePill = document.getElementById('userRolePill');
    const roleBadge = document.getElementById('userRoleBadge');
    rolePill.style.display = 'flex';
    roleBadge.innerText = `${user.username} (${role.toUpperCase()})`;

    document.getElementById('btnLogout').style.display = 'flex';
    // Officer & Admin can view ML Benchmarks and Triage 1930 Complaints
    const canTriage = role === 'officer' || role === 'admin';
    document.getElementById('btnShowMetricsModal').style.display = canTriage ? 'flex' : 'none';
    document.getElementById('officerComplaintsPanel').style.display = canTriage ? 'block' : 'none';

    // Only System Admin sees Admin RBAC Console
    document.getElementById('btnOpenAdminModal').style.display = role === 'admin' ? 'flex' : 'none';

    // Pre-fill citizen name in complaint form if citizen
    const incName = document.getElementById('incName');
    if (incName && user.full_name) {
      incName.value = user.full_name;
    }

    refreshAuditLog();
    if (!pollingTimer) {
      pollingTimer = setInterval(() => {
        if (currentUser) refreshAuditLog();
      }, 6000);
    }
  }

  // Login / Register Tab Switching
  const tabAuthLogin = document.getElementById('tabAuthLogin');
  const tabAuthRegister = document.getElementById('tabAuthRegister');
  const loginFormEl = document.getElementById('loginForm');
  const registerFormEl = document.getElementById('registerForm');

  tabAuthLogin.addEventListener('click', () => {
    tabAuthLogin.classList.add('active');
    tabAuthRegister.classList.remove('active');
    loginFormEl.style.display = 'block';
    registerFormEl.style.display = 'none';
    showAuthError('');
  });

  tabAuthRegister.addEventListener('click', () => {
    tabAuthRegister.classList.add('active');
    tabAuthLogin.classList.remove('active');
    registerFormEl.style.display = 'block';
    loginFormEl.style.display = 'none';
    showAuthError('');
  });

  // Demo Role Preset Buttons
  document.querySelectorAll('.role-preset-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      tabAuthLogin.click();
      document.getElementById('loginUsername').value = btn.dataset.user;
      document.getElementById('loginPassword').value = btn.dataset.pass;
    });
  });

  // Password Toggle
  document.getElementById('btnToggleLoginPwd').addEventListener('click', () => {
    const pwdInput = document.getElementById('loginPassword');
    pwdInput.type = pwdInput.type === 'password' ? 'text' : 'password';
  });

  // Login Submit
  loginFormEl.addEventListener('submit', async (e) => {
    e.preventDefault();
    showAuthError('');
    const username = document.getElementById('loginUsername').value.trim();
    const password = document.getElementById('loginPassword').value;
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password })
      });
      const data = await res.json();
      if (!res.ok) {
        showAuthError(data.detail || 'Invalid login credentials.');
        return;
      }
      setAuthToken(data.token);
      applyRolePermissions(data.user);
    } catch (err) {
      showAuthError('Unable to reach authentication service.');
    }
  });

  // Citizen Register Submit
  registerFormEl.addEventListener('submit', async (e) => {
    e.preventDefault();
    showAuthError('');
    const full_name = document.getElementById('regFullName').value.trim();
    const username = document.getElementById('regUsername').value.trim();
    const password = document.getElementById('regPassword').value;
    try {
      const res = await fetch('/api/auth/register', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password, full_name })
      });
      const data = await res.json();
      if (!res.ok) {
        showAuthError(data.detail || 'Registration failed.');
        return;
      }
      setAuthToken(data.token);
      applyRolePermissions(data.user);
    } catch (err) {
      showAuthError('Unable to reach registration service.');
    }
  });

  // Sign Out
  document.getElementById('btnLogout').addEventListener('click', async () => {
    try {
      await authFetch('/api/auth/logout', { method: 'POST' });
    } catch (e) {}
    speech.stopSpeaking();
    showLoginGate('');
  });

  // Quick Prompt definitions per language
  const PROMPTS = {
    en: [
      "I lost money in a UPI fraud. What should I do?",
      "How does Helpline 1930 work?",
      "Why are electricity bill messages dangerous?",
      "How many scams have been flagged?"
    ],
    kn: [
      "ನನ್ನ ಖಾತೆಯಿಂದ ಹಣ ಕಡಿತವಾಗಿದೆ, ಏನು ಮಾಡಬೇಕು?",
      "1930 ಸಹಾಯವಾಣಿ ಹೇಗೆ ಕೆಲಸ ಮಾಡುತ್ತದೆ?",
      "ವಿದ್ಯುತ್ ಬಿಲ್ ವಂಚನೆ ಎಂದರೇನು?",
      "ಇಲ್ಲಿಯವರೆಗೆ ಎಷ್ಟು ವಂಚನೆಗಳು ಪತ್ತೆಯಾಗಿವೆ?"
    ],
    ml: [
      "എന്റെ യുപിഐയിൽ നിന്ന് പണം നഷ്ടപ്പെട്ടു, എന്ത് ചെയ്യണം?",
      "1930 ഹെൽപ്പ് ലൈൻ എങ്ങനെ സഹായിക്കും?",
      "വൈദ്യുതി ബിൽ തട്ടിപ്പ് എങ്ങനെ തിരിച്ചറിയാം?",
      "ഇതുവരെ എത്ര തട്ടിപ്പുകൾ റിപ്പോർട്ട് ചെയ്തു?"
    ]
  };

  // Speech Engine Init
  const speech = new SpeechEngine(
    // onResult
    (transcript) => {
      document.getElementById('queryInput').value = '';
      sendChatbotQuery(transcript);
    },
    // onStateChange
    (state) => {
      const micBtn = document.getElementById('micBtn');
      if (state === 'recording') {
        micBtn.classList.add('recording');
        avatar.setState('analyzing', currentLang);
      } else {
        micBtn.classList.remove('recording');
      }
    }
  );

  // Language Selector Switcher (Synced across Desktop & Mobile bars)
  const langBtns = document.querySelectorAll('.lang-btn');
  langBtns.forEach(btn => {
    btn.addEventListener('click', () => {
      currentLang = btn.dataset.lang;
      langBtns.forEach(b => {
        b.classList.toggle('active', b.dataset.lang === currentLang);
      });
      speech.setLanguage(currentLang);
      updateQuickPrompts();
      avatar.setState(avatar.currentState, currentLang);
    });
  });

  function updateQuickPrompts() {
    const container = document.getElementById('quickPromptsContainer');
    container.innerHTML = '';
    const prompts = PROMPTS[currentLang] || PROMPTS['en'];
    prompts.forEach(p => {
      const chip = document.createElement('button');
      chip.className = 'prompt-chip';
      chip.innerText = p;
      chip.onclick = () => {
        document.getElementById('queryInput').value = '';
        sendChatbotQuery(p);
      };
      container.appendChild(chip);
    });
  }
  updateQuickPrompts();

  let chatHistory = [];
  let isFirstChatTurn = true;

  function escapeHtml(str) {
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
  }

  function appendChatMessage(role, text, langCode) {
    const dialogueBox = document.getElementById('dialogueBox');
    if (isFirstChatTurn) {
      dialogueBox.innerHTML = '';
      isFirstChatTurn = false;
    }

    const msgEl = document.createElement('div');
    msgEl.className = `chat-msg ${role}`;

    const meta = document.createElement('div');
    meta.className = 'chat-msg-meta';
    const labelSpan = document.createElement('span');
    labelSpan.innerText = role === 'user' ? 'YOU' : `AI ANALYST (${(langCode || currentLang).toUpperCase()})`;
    meta.appendChild(labelSpan);

    if (role === 'assistant') {
      const listenBtn = document.createElement('button');
      listenBtn.innerText = '🔊 Listen';
      listenBtn.style.cssText = 'background:none; border:none; color:var(--ibm-blue-60); cursor:pointer; font-size:0.7rem; font-family:var(--font-mono); padding:0;';
      const spokenLang = langCode || currentLang;
      listenBtn.onclick = () => speech.speak(text, spokenLang);
      meta.appendChild(listenBtn);
    }

    const body = document.createElement('div');
    body.innerHTML = escapeHtml(text);

    msgEl.appendChild(meta);
    msgEl.appendChild(body);
    dialogueBox.appendChild(msgEl);
    dialogueBox.scrollTop = dialogueBox.scrollHeight;
  }

  const btnClearChat = document.getElementById('btnClearChat');
  if (btnClearChat) {
    btnClearChat.addEventListener('click', () => {
      chatHistory = [];
      isFirstChatTurn = true;
      speech.stopSpeaking();
      document.getElementById('dialogueBox').innerHTML = `
        <div class="chat-msg assistant">
          <div class="chat-msg-meta"><span>AI ANALYST</span></div>
          <em>Chat cleared. Ask any cybersecurity question or paste a suspicious link/SMS in English, Kannada, or Malayalam.</em>
        </div>
      `;
    });
  }

  // Mic Button
  document.getElementById('micBtn').addEventListener('click', () => {
    speech.toggleListening();
  });

  // Query Submit Form
  document.getElementById('sendQueryBtn').addEventListener('click', () => {
    const inputEl = document.getElementById('queryInput');
    const text = inputEl.value.trim();
    if (text) {
      inputEl.value = '';
      sendChatbotQuery(text);
    }
  });

  document.getElementById('queryInput').addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      const inputEl = document.getElementById('queryInput');
      const text = inputEl.value.trim();
      if (text) {
        inputEl.value = '';
        sendChatbotQuery(text);
      }
    }
  });

  // Main Conversational Voice / Text Query Function
  async function sendChatbotQuery(queryText) {
    const langAtSend = currentLang;
    avatar.setState('analyzing', langAtSend);
    appendChatMessage('user', queryText, langAtSend);

    const dialogueBox = document.getElementById('dialogueBox');
    const typingEl = document.createElement('div');
    typingEl.className = 'chat-msg assistant';
    typingEl.innerHTML = '<em>Analyzing query...</em>';
    dialogueBox.appendChild(typingEl);
    dialogueBox.scrollTop = dialogueBox.scrollHeight;

    try {
      const res = await authFetch('/api/assistant/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          query_text: queryText,
          target_lang: langAtSend,
          history: chatHistory
        })
      });

      if (typingEl.parentNode) typingEl.remove();

      if (!res.ok) throw new Error("Assistant request failed");
      const data = await res.json();

      const replyLang = data.language || langAtSend;
      avatar.setState(data.avatar_state || 'normal', replyLang);
      appendChatMessage('assistant', data.spoken_text, replyLang);

      chatHistory.push({ role: 'user', text: queryText });
      chatHistory.push({ role: 'assistant', text: data.spoken_text });
      if (chatHistory.length > 12) chatHistory = chatHistory.slice(-12);

      speech.speak(data.spoken_text, replyLang);

      if (data.scan_id) {
        refreshAuditLog();
      }
    } catch (err) {
      console.error(err);
      if (typingEl.parentNode) typingEl.remove();
      appendChatMessage('assistant', 'Error: Could not reach AI voice assistant. Please check if the server is running.', langAtSend);
      avatar.setState('normal', langAtSend);
    }
  }

  // Dual Module Tab Switcher
  const tabScam = document.getElementById('tabScamDetector');
  const tabIncident = document.getElementById('tabIncidentHelper');
  const scamSec = document.getElementById('scamDetectorSection');
  const incidentSec = document.getElementById('incidentHelperSection');

  tabScam.addEventListener('click', () => {
    tabScam.classList.add('active');
    tabIncident.classList.remove('active');
    scamSec.style.display = 'block';
    incidentSec.style.display = 'none';
  });

  tabIncident.addEventListener('click', () => {
    tabIncident.classList.add('active');
    tabScam.classList.remove('active');
    incidentSec.style.display = 'block';
    scamSec.style.display = 'none';
  });

  // =========================================================================
  // Sub-tabs within Scam Console (Link, Message, QR)
  // =========================================================================
  const subTabLink = document.getElementById('subTabLink');
  const subTabMessage = document.getElementById('subTabMessage');
  const subTabQR = document.getElementById('subTabQR');
  const linkSubPanel = document.getElementById('linkSubPanel');
  const messageSubPanel = document.getElementById('messageSubPanel');
  const qrSubPanel = document.getElementById('qrSubPanel');

  function switchScamSubTab(activeTab, activePanel) {
    [subTabLink, subTabMessage, subTabQR].forEach(t => t.classList.remove('active'));
    [linkSubPanel, messageSubPanel, qrSubPanel].forEach(p => p.style.display = 'none');
    activeTab.classList.add('active');
    activePanel.style.display = 'block';
  }

  subTabLink.addEventListener('click', () => switchScamSubTab(subTabLink, linkSubPanel));
  subTabMessage.addEventListener('click', () => switchScamSubTab(subTabMessage, messageSubPanel));
  subTabQR.addEventListener('click', () => switchScamSubTab(subTabQR, qrSubPanel));

  // =========================================================================
  // Link Threat & Risk of Opening Inspector
  // =========================================================================
  const linkInput = document.getElementById('linkInput');
  const btnClearLink = document.getElementById('btnClearLink');
  let lastLinkSpoken = "";

  btnClearLink.addEventListener('click', () => {
    linkInput.value = '';
    document.getElementById('linkResultCard').style.display = 'none';
  });

  // Link Presets
  document.getElementById('presetLinkSbi').addEventListener('click', () => {
    linkInput.value = "http://192.168.1.10/sbi-netbanking-verify";
    triggerLinkAnalysis();
  });

  document.getElementById('presetLinkBescom').addEventListener('click', () => {
    linkInput.value = "http://bescom-bill-update.online/pay";
    triggerLinkAnalysis();
  });

  document.getElementById('presetLinkApk').addEventListener('click', () => {
    linkInput.value = "http://secure-support-download.top/app.apk";
    triggerLinkAnalysis();
  });

  document.getElementById('presetLinkUpi').addEventListener('click', () => {
    linkInput.value = "upi://pay?pa=fake_refund@ybl&pn=CustomerDesk&am=10000";
    triggerLinkAnalysis();
  });

  document.getElementById('presetLinkLegitSbi').addEventListener('click', () => {
    linkInput.value = "https://onlinesbi.sbi";
    triggerLinkAnalysis();
  });

  document.getElementById('presetLinkLegitGov').addEventListener('click', () => {
    linkInput.value = "https://bescom.karnataka.gov.in";
    triggerLinkAnalysis();
  });

  document.getElementById('btnAnalyzeLink').addEventListener('click', () => {
    triggerLinkAnalysis();
  });

  async function triggerLinkAnalysis() {
    const url = linkInput.value.trim();
    if (!url) {
      alert("Please paste or enter a link to inspect.");
      return;
    }

    avatar.setState('analyzing', currentLang);
    try {
      const res = await authFetch('/api/detect/link', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: url, lang: currentLang })
      });
      const data = await res.json();
      displayLinkResult(data);
      refreshAuditLog();
    } catch (e) {
      console.error(e);
      avatar.setState('normal', currentLang);
    }
  }

  let currentLinkData = null;
  let currentLinkDisplayLang = 'en';

  function displayLinkResult(data, displayLang, shouldSpeak = true) {
    currentLinkData = data;
    displayLang = displayLang || currentLang || 'en';
    currentLinkDisplayLang = displayLang;

    const card = document.getElementById('linkResultCard');
    card.style.display = 'block';

    // Update active language pill in link result bar
    document.querySelectorAll('.lang-select-link').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.lang === displayLang);
    });

    // Check if translations available
    const t = (data.translations && data.translations[displayLang]) ? data.translations[displayLang] : {
      verdict: data.verdict,
      fraud_type: data.fraud_type,
      risk_title: data.opening_risk ? data.opening_risk.title : "Risk Assessment",
      risk_description: data.opening_risk ? data.opening_risk.description : "",
      consequences: data.opening_risk ? data.opening_risk.consequences : [],
      protective_actions: data.protective_actions || [],
      technical_flags: data.technical_flags || data.flags || [],
      spoken_text: data.spoken_text
    };

    const badge = document.getElementById('linkVerdictBadge');
    badge.innerText = t.verdict;
    badge.className = 'badge ' + (data.is_fraud ? 'badge-dos' : 'badge-normal');

    const scoreEl = document.getElementById('linkRiskScore');
    scoreEl.innerText = `Risk Score: ${data.risk_score}%`;
    scoreEl.style.color = data.risk_score >= 60 ? 'var(--cds-support-error)' : (data.risk_score >= 35 ? 'var(--cds-support-warning)' : 'var(--cds-support-success)');

    document.getElementById('linkFraudType').innerText = t.fraud_type || "Link Inspection";
    document.getElementById('linkHostname').innerText = data.hostname || "Direct IP / Unresolved";

    // Risk of Opening Box
    const riskBox = document.getElementById('linkRiskBox');
    if (data.is_fraud) {
      riskBox.className = 'risk-warning-box' + (data.risk_score < 60 ? ' warning' : '');
    } else {
      riskBox.className = 'risk-warning-box safe';
    }

    document.getElementById('linkRiskTitle').innerText = t.risk_title || "Risk Assessment of Opening";
    document.getElementById('linkRiskDesc').innerText = t.risk_description || "No anomalous patterns identified.";

    // Consequences
    const consContainer = document.getElementById('linkConsequencesList');
    consContainer.innerHTML = '';
    const consequences = t.consequences || [];
    consequences.forEach(cons => {
      const item = document.createElement('div');
      item.className = 'consequence-item';
      item.innerHTML = `<span style="color:var(--cds-support-error); font-weight:bold;">⚡</span><span>${cons}</span>`;
      consContainer.appendChild(item);
    });

    // Protective Actions
    const protContainer = document.getElementById('linkProtectiveActionsList');
    protContainer.innerHTML = '';
    const actions = t.protective_actions || [];
    actions.forEach(act => {
      const item = document.createElement('div');
      item.className = 'protection-item';
      item.innerHTML = `<span>${act}</span>`;
      protContainer.appendChild(item);
    });

    // Technical Flags
    const flagsList = document.getElementById('linkTechnicalFlagsList');
    flagsList.innerHTML = '';
    const flags = t.technical_flags || [];
    flags.forEach(f => {
      const li = document.createElement('li');
      li.innerText = f;
      flagsList.appendChild(li);
    });

    // Spoken Audio Text
    lastLinkSpoken = t.spoken_text;
    document.getElementById('linkSpokenText').innerText = t.spoken_text;

    // Avatar state
    if (data.severity === 'CRITICAL') {
      avatar.setState('critical', displayLang);
    } else if (data.severity === 'HIGH') {
      avatar.setState('analyzing', displayLang);
    } else {
      avatar.setState('normal', displayLang);
    }

    // Voice Readout
    if (shouldSpeak) {
      speech.speak(t.spoken_text, displayLang);
    }
  }

  // Language switch buttons inside link result card
  document.querySelectorAll('.lang-select-link').forEach(btn => {
    btn.addEventListener('click', () => {
      const targetLang = btn.dataset.lang;
      if (currentLinkData) {
        displayLinkResult(currentLinkData, targetLang, true);
      }
    });
  });

  // Dedicated Read Aloud Buttons for Link
  document.getElementById('btnLinkSpeakEn').addEventListener('click', () => {
    if (currentLinkData) displayLinkResult(currentLinkData, 'en', true);
  });
  document.getElementById('btnLinkSpeakKn').addEventListener('click', () => {
    if (currentLinkData) displayLinkResult(currentLinkData, 'kn', true);
  });
  document.getElementById('btnLinkSpeakMl').addEventListener('click', () => {
    if (currentLinkData) displayLinkResult(currentLinkData, 'ml', true);
  });

  // Presets for Scam Message Detector
  const msgInput = document.getElementById('messageInput');
  document.getElementById('presetElectricityKn').addEventListener('click', () => {
    msgInput.value = "ಪ್ರಿಯ ಗ್ರಾಹಕರೇ, ನಿಮ್ಮ ಹಿಂದಿನ ತಿಂಗಳ ವಿದ್ಯುತ್ ಬಿಲ್ ಪಾವತಿಯಾಗಿಲ್ಲ. ಇಂದು ರಾತ್ರಿ 9:30 ಕ್ಕೆ ನಿಮ್ಮ ವಿದ್ಯುತ್ ಸಂಪರ್ಕ ಕಡಿತಗೊಳ್ಳುತ್ತದೆ. ತಕ್ಷಣ ಸಂಪರ್ಕಿಸಿ: 9876543210";
  });

  document.getElementById('presetBankKycMl').addEventListener('click', () => {
    msgInput.value = "നിങ്ങളുടെ SBI അക്കൗണ്ട് താൽക്കാലികമായി ബ്ലോക്ക് ചെയ്തിരിക്കുന്നു. പാൻ കാർഡ് ഉടൻ അപ്‌ഡേറ്റ് ചെയ്യാൻ ഈ ലിങ്കിൽ ക്ലിക്ക് ചെയ്യുക: http://192.168.1.10/sbi-verify";
  });

  document.getElementById('presetJobScamEn').addEventListener('click', () => {
    msgInput.value = "Amazon Part-Time Job: Work 2 hours daily from home and earn up to 45,000 monthly. Daily payout. Register: http://claim-part-time-job.top";
  });

  document.getElementById('presetBenignEn').addEventListener('click', () => {
    msgInput.value = "Your electricity bill payment of INR 840 was successful. Transaction ID: TXN490218. Official BESCOM notification.";
  });

  // Analyze Message Button
  let lastScamSpoken = "";
  document.getElementById('btnAnalyzeMessage').addEventListener('click', async () => {
    const text = msgInput.value.trim();
    if (!text) {
      alert("Please enter message text to inspect.");
      return;
    }

    avatar.setState('analyzing', currentLang);
    try {
      const res = await authFetch('/api/detect/message', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ message_text: text, lang: currentLang })
      });
      const data = await res.json();
      displayScamResult(data);
      refreshAuditLog();
    } catch (e) {
      console.error(e);
      avatar.setState('normal', currentLang);
    }
  });

  let currentScamData = null;
  let currentScamDisplayLang = 'en';

  function displayScamResult(data, displayLang, shouldSpeak = true) {
    currentScamData = data;
    displayLang = displayLang || currentLang || 'en';
    currentScamDisplayLang = displayLang;

    const card = document.getElementById('scamResultCard');
    card.style.display = 'block';

    // Update active language pill in message result bar
    document.querySelectorAll('.lang-select-msg').forEach(btn => {
      btn.classList.toggle('active', btn.dataset.lang === displayLang);
    });

    // Check if translations available
    const t = (data.translations && data.translations[displayLang]) ? data.translations[displayLang] : {
      verdict: data.verdict,
      category: data.category,
      red_flags: data.red_flags || [],
      spoken_text: data.spoken_text
    };

    const badge = document.getElementById('scamVerdictBadge');
    badge.innerText = t.verdict;
    badge.className = 'badge ' + (data.is_scam ? 'badge-dos' : 'badge-normal');

    const confEl = document.getElementById('scamConfidence');
    confEl.innerText = `Confidence: ${(data.confidence * 100).toFixed(0)}%`;
    confEl.style.color = data.is_scam ? 'var(--cds-support-error)' : 'var(--cds-support-success)';

    document.getElementById('scamCategoryTitle').innerText = t.category;

    const list = document.getElementById('scamRedFlagsList');
    list.innerHTML = '';
    (t.red_flags || []).forEach(f => {
      const li = document.createElement('li');
      li.innerText = f;
      list.appendChild(li);
    });

    // Embedded link risk notice if present
    const embedBox = document.getElementById('msgEmbeddedLinkBox');
    if (data.embedded_link && data.embedded_link.opening_risk) {
      embedBox.style.display = 'block';
      const oRisk = (data.embedded_link.translations && data.embedded_link.translations[displayLang])
        ? data.embedded_link.translations[displayLang]
        : data.embedded_link.opening_risk;
      const title = oRisk.risk_title || oRisk.title || "Risk of Opening Link";
      const desc = oRisk.risk_description || oRisk.description || "";
      document.getElementById('msgEmbeddedLinkDesc').innerHTML = `
        <strong>${title}</strong>: ${desc}
      `;
    } else {
      embedBox.style.display = 'none';
    }

    lastScamSpoken = t.spoken_text;
    document.getElementById('scamSpokenText').innerText = t.spoken_text;

    // Avatar visual state
    if (data.severity === 'CRITICAL') {
      avatar.setState('critical', displayLang);
    } else if (data.severity === 'HIGH') {
      avatar.setState('analyzing', displayLang);
    } else {
      avatar.setState('normal', displayLang);
    }

    // Voice playback
    if (shouldSpeak) {
      speech.speak(t.spoken_text, displayLang);
    }
  }

  // Language switch buttons inside message result card
  document.querySelectorAll('.lang-select-msg').forEach(btn => {
    btn.addEventListener('click', () => {
      const targetLang = btn.dataset.lang;
      if (currentScamData) {
        displayScamResult(currentScamData, targetLang, true);
      }
    });
  });

  // Dedicated Read Aloud Buttons for Message
  document.getElementById('btnMsgSpeakEn').addEventListener('click', () => {
    if (currentScamData) displayScamResult(currentScamData, 'en', true);
  });
  document.getElementById('btnMsgSpeakKn').addEventListener('click', () => {
    if (currentScamData) displayScamResult(currentScamData, 'kn', true);
  });
  document.getElementById('btnMsgSpeakMl').addEventListener('click', () => {
    if (currentScamData) displayScamResult(currentScamData, 'ml', true);
  });

  // QR Code Scanner Action
  document.getElementById('btnScanQR').addEventListener('click', async () => {
    const fileInput = document.getElementById('qrUploadInput');
    if (!fileInput.files || fileInput.files.length === 0) {
      alert("Please choose a QR code image to scan.");
      return;
    }
    const formData = new FormData();
    formData.append("file", fileInput.files[0]);

    avatar.setState('analyzing', currentLang);
    try {
      const res = await authFetch(`/api/detect/qr?lang=${currentLang}`, {
        method: 'POST',
        body: formData
      });
      if (!res.ok) {
        const err = await res.json();
        alert(err.detail || "QR code decode failed.");
        avatar.setState('normal', currentLang);
        return;
      }
      const data = await res.json();
      linkInput.value = data.url;
      switchScamSubTab(subTabLink, linkSubPanel);
      displayLinkResult(data);
      refreshAuditLog();
    } catch (e) {
      console.error(e);
      avatar.setState('normal', currentLang);
    }
  });

  // Incident Helper / Complaint Form Submission
  const complaintForm = document.getElementById('complaintForm');
  complaintForm.addEventListener('submit', async (e) => {
    e.preventDefault();
    avatar.setState('analyzing', currentLang);

    const payload = {
      incident_type: document.getElementById('incType').value,
      complainant_name: document.getElementById('incName').value,
      complainant_phone: document.getElementById('incPhone').value,
      victim_bank_wallet: document.getElementById('incBank').value,
      transaction_id_utr: document.getElementById('incUTR').value,
      amount_lost: parseFloat(document.getElementById('incAmount').value) || 0.0,
      suspect_details: document.getElementById('incSuspect').value,
      incident_narrative: document.getElementById('incNarrative').value,
      lang: currentLang
    };

    try {
      const res = await authFetch('/api/incident/complaint/generate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const data = await res.json();

      const card = document.getElementById('complaintDraftCard');
      card.style.display = 'block';
      document.getElementById('complaintDraftText').innerText = data.formal_complaint_text;

      avatar.setState('normal', currentLang);
      speech.speak(data.spoken_summary, currentLang);
      refreshAuditLog();
    } catch (err) {
      console.error(err);
      avatar.setState('normal', currentLang);
    }
  });

  document.getElementById('btnCopyComplaint').addEventListener('click', () => {
    const text = document.getElementById('complaintDraftText').innerText;
    navigator.clipboard.writeText(text);
    alert("Official Complaint Draft copied to clipboard! You can now paste it into cybercrime.gov.in or print it for police submission.");
  });

  // Refresh Audit History Logs
  async function refreshAuditLog() {
    if (!currentUser) return;
    try {
      const scansRes = await authFetch('/api/scans/history?limit=10');
      const scansData = await scansRes.json();

      const metricsRes = await authFetch('/api/metrics');
      const metricsData = await metricsRes.json();
      const live = metricsData.live_metrics || {};

      document.getElementById('metricTotalScams').innerText = live.scams_flagged || 0;
      document.getElementById('metricTotalComplaints').innerText = live.complaints_generated || 0;

      const container = document.getElementById('auditLogContainer');
      container.innerHTML = '';

      scansData.scans.forEach((item, idx) => {
        const div = document.createElement('div');
        div.className = 'alert-item' + (item.is_scam ? ' threat' : '') + (idx === 0 ? ' selected' : '');
        div.innerHTML = `
          <div class="alert-item-header">
            <span class="alert-item-title">#${item.id} [${item.target_type}] ${item.category}</span>
            <span class="badge ${item.is_scam ? 'badge-dos' : 'badge-normal'}">${item.verdict}</span>
          </div>
          <div class="alert-item-details">
            <span style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap; max-width:210px;">${item.content}</span>
            <span>Conf: ${(item.confidence * 100).toFixed(0)}%</span>
          </div>
        `;

        div.addEventListener('click', () => {
          document.querySelectorAll('.alert-item').forEach(el => el.classList.remove('selected'));
          div.classList.add('selected');
          renderAuditDetail(item);
          speech.speak(item.spoken_summary, currentLang);
        });

        container.appendChild(div);
      });

      if (scansData.scans.length > 0) {
        renderAuditDetail(scansData.scans[0]);
      }

      // If Officer or Admin, also refresh 1930 Complaint Triage Panel
      if (currentUser && (currentUser.role === 'officer' || currentUser.role === 'admin')) {
        await refreshOfficerComplaints();
      }
    } catch (e) {
      if (e.message !== 'Unauthorized') console.error(e);
    }
  }

  async function refreshOfficerComplaints() {
    const listEl = document.getElementById('officerComplaintsList');
    if (!listEl) return;
    try {
      const res = await authFetch('/api/complaints/history?limit=8');
      if (!res.ok) return;
      const data = await res.json();
      listEl.innerHTML = '';
      (data.complaints || []).forEach(c => {
        const card = document.createElement('div');
        card.className = 'officer-complaint-card';
        card.innerHTML = `
          <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:4px;">
            <strong>#${c.complaint_id} &bull; ${escapeHtml(c.complainant_name)}</strong>
            <span style="font-family:var(--font-mono); color:var(--cds-support-error); font-weight:600;">INR ${c.amount_lost}</span>
          </div>
          <div style="font-size:0.72rem; color:var(--cds-text-secondary); margin-bottom:6px;">
            ${escapeHtml(c.incident_type)} &bull; UTR: <code>${escapeHtml(c.transaction_id_utr)}</code>
          </div>
          <div style="display:flex; gap:6px; align-items:center;">
            <span style="font-size:0.7rem; color:var(--cds-text-helper); font-family:var(--font-mono);">STATUS:</span>
            <select class="form-control triage-select" data-cid="${c.complaint_id}" style="padding:3px 6px; font-size:0.72rem; flex:1;">
              <option value="DRAFT_GENERATED" ${c.status === 'DRAFT_GENERATED' ? 'selected' : ''}>DRAFT_GENERATED</option>
              <option value="LIEN_INITIATED" ${c.status === 'LIEN_INITIATED' ? 'selected' : ''}>LIEN_INITIATED</option>
              <option value="FIR_REGISTERED" ${c.status === 'FIR_REGISTERED' ? 'selected' : ''}>FIR_REGISTERED</option>
              <option value="RESOLVED" ${c.status === 'RESOLVED' ? 'selected' : ''}>RESOLVED</option>
            </select>
          </div>
        `;
        const select = card.querySelector('.triage-select');
        select.addEventListener('change', async () => {
          try {
            const up = await authFetch(`/api/complaints/${c.complaint_id}/status`, {
              method: 'PATCH',
              headers: { 'Content-Type': 'application/json' },
              body: JSON.stringify({ status: select.value })
            });
            if (!up.ok) alert('Unable to update complaint status.');
          } catch (err) {
            console.error(err);
          }
        });
        listEl.appendChild(card);
      });
    } catch (e) {
      console.error(e);
    }
  }

  function renderAuditDetail(item) {
    document.getElementById('auditDetailTitle').innerText = `#${item.id} - ${item.category}`;
    const container = document.getElementById('auditDetailContent');
    container.innerHTML = '';

    const flags = item.red_flags || [];
    flags.forEach((f, i) => {
      const p = document.createElement('p');
      p.style.fontSize = '0.78rem';
      p.style.color = 'var(--cds-text-secondary)';
      p.style.marginBottom = '6px';
      p.innerHTML = `<strong>• Factor ${i + 1}:</strong> ${f}`;
      container.appendChild(p);
    });
  }

  // Model Evaluation Modal (Officer & Admin)
  const modal = document.getElementById('metricsModal');
  document.getElementById('btnShowMetricsModal').addEventListener('click', async () => {
    try {
      const res = await authFetch('/api/metrics');
      const data = await res.json();
      const perf = data.model_performance || {};

      const tableBody = document.getElementById('metricsTableBody');
      tableBody.innerHTML = `
        <tr style="border-bottom:1px solid var(--cds-border-subtle);">
          <td style="padding:8px 12px; font-weight:600;">${perf.model_name || 'TF-IDF + Naive Bayes'}</td>
          <td style="padding:8px 12px; font-family:var(--font-mono);">${((perf.accuracy || 0.99) * 100).toFixed(2)}%</td>
          <td style="padding:8px 12px; font-family:var(--font-mono);">${((perf.precision || 0.99) * 100).toFixed(2)}%</td>
          <td style="padding:8px 12px; font-family:var(--font-mono);">${((perf.recall || 0.99) * 100).toFixed(2)}%</td>
          <td style="padding:8px 12px; font-family:var(--font-mono);">${((perf.f1_score || 0.99) * 100).toFixed(2)}%</td>
        </tr>
      `;
      modal.style.display = 'flex';
    } catch (e) {
      console.error(e);
    }
  });

  document.getElementById('btnCloseMetricsModal').addEventListener('click', () => {
    modal.style.display = 'none';
  });

  // Admin RBAC User Management Modal
  const adminModal = document.getElementById('adminModal');
  document.getElementById('btnOpenAdminModal').addEventListener('click', async () => {
    await loadAdminUsers();
    adminModal.style.display = 'flex';
  });

  document.getElementById('btnCloseAdminModal').addEventListener('click', () => {
    adminModal.style.display = 'none';
  });

  async function loadAdminUsers() {
    const tbody = document.getElementById('adminUsersTableBody');
    if (!tbody) return;
    try {
      const res = await authFetch('/api/admin/users');
      if (!res.ok) return;
      const data = await res.json();
      tbody.innerHTML = '';
      (data.users || []).forEach(u => {
        const tr = document.createElement('tr');
        tr.style.borderBottom = '1px solid var(--cds-border-subtle)';
        tr.innerHTML = `
          <td style="padding:8px 10px; font-family:var(--font-mono);">#${u.id}</td>
          <td style="padding:8px 10px; font-weight:600;">${escapeHtml(u.username)}</td>
          <td style="padding:8px 10px;">${escapeHtml(u.full_name)}</td>
          <td style="padding:8px 10px;">
            <select class="form-control admin-role-select" style="padding:3px 6px; font-size:0.74rem;" ${currentUser && u.id === currentUser.id ? 'disabled' : ''}>
              <option value="citizen" ${u.role === 'citizen' ? 'selected' : ''}>CITIZEN</option>
              <option value="officer" ${u.role === 'officer' ? 'selected' : ''}>OFFICER</option>
              <option value="admin" ${u.role === 'admin' ? 'selected' : ''}>ADMIN</option>
            </select>
          </td>
          <td style="padding:8px 10px;">
            <button class="btn-action admin-status-btn" style="padding:3px 8px; font-size:0.72rem;" ${currentUser && u.id === currentUser.id ? 'disabled' : ''}>
              ${u.is_active ? '🟢 Active' : '🔴 Disabled'}
            </button>
          </td>
        `;
        const roleSelect = tr.querySelector('.admin-role-select');
        roleSelect.addEventListener('change', async () => {
          await authFetch(`/api/admin/users/${u.id}`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ role: roleSelect.value })
          });
          await loadAdminUsers();
        });
        const statusBtn = tr.querySelector('.admin-status-btn');
        statusBtn.addEventListener('click', async () => {
          await authFetch(`/api/admin/users/${u.id}`, {
            method: 'PATCH',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ is_active: !u.is_active })
          });
          await loadAdminUsers();
        });
        tbody.appendChild(tr);
      });
    } catch (e) {
      console.error(e);
    }
  }

  document.getElementById('adminCreateUserForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const msgEl = document.getElementById('adminFormMsg');
    msgEl.innerText = '';
    const payload = {
      username: document.getElementById('adminNewUser').value.trim(),
      full_name: document.getElementById('adminNewName').value.trim(),
      password: document.getElementById('adminNewPass').value,
      role: document.getElementById('adminNewRole').value
    };
    try {
      const res = await authFetch('/api/admin/users', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });
      const data = await res.json();
      if (!res.ok) {
        msgEl.style.color = 'var(--cds-support-error)';
        msgEl.innerText = data.detail || 'Could not create user.';
        return;
      }
      msgEl.style.color = 'var(--cds-support-success)';
      msgEl.innerText = `User '${data.user.username}' created with role ${data.user.role.toUpperCase()}.`;
      e.target.reset();
      await loadAdminUsers();
    } catch (err) {
      console.error(err);
    }
  });

  // =========================================================================
  // Mobile / Phone UI Navigation & Preview Toggle
  // =========================================================================
  const colVoice = document.getElementById('colVoice');
  const colConsole = document.getElementById('colConsole');
  const colAudit = document.getElementById('colAudit');
  const mobileNavBtns = document.querySelectorAll('.mobile-nav-btn');

  function switchMobileView(target) {
    [colVoice, colConsole, colAudit].forEach(c => {
      if (c) c.classList.remove('mobile-active');
    });
    mobileNavBtns.forEach(b => {
      b.classList.toggle('active', b.dataset.target === target);
    });

    if (target === 'chat') {
      if (colVoice) colVoice.classList.add('mobile-active');
    } else if (target === 'audit') {
      if (colAudit) colAudit.classList.add('mobile-active');
    } else if (target === 'incident') {
      if (colConsole) colConsole.classList.add('mobile-active');
      tabIncident.click();
    } else {
      if (colConsole) colConsole.classList.add('mobile-active');
      tabScam.click();
    }
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  mobileNavBtns.forEach(btn => {
    btn.addEventListener('click', () => {
      switchMobileView(btn.dataset.target);
    });
  });

  const btnTogglePhoneView = document.getElementById('btnTogglePhoneView');
  if (btnTogglePhoneView) {
    btnTogglePhoneView.addEventListener('click', () => {
      const isMobile = document.body.classList.toggle('mobile-mode');
      btnTogglePhoneView.innerHTML = isMobile ? '💻 Desktop UI' : '📱 Phone UI';
      btnTogglePhoneView.style.background = isMobile ? 'var(--ibm-blue-60)' : '';
      btnTogglePhoneView.style.color = isMobile ? '#ffffff' : '';
      if (isMobile) {
        switchMobileView('scan');
      }
    });
  }

  // Initial Session Verification (RBAC Gate)
  async function bootstrapAuth() {
    const token = getAuthToken();
    if (!token) {
      showLoginGate('');
      return;
    }
    try {
      const res = await fetch('/api/auth/me', {
        headers: { 'Authorization': `Bearer ${token}` }
      });
      if (!res.ok) {
        showLoginGate('');
        return;
      }
      const data = await res.json();
      applyRolePermissions(data.user);
    } catch (e) {
      showLoginGate('');
    }
  }

  bootstrapAuth();
});
