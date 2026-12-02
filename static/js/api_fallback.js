/**
 * Client-Side Static Hosting Fallback (GitHub Pages Compatibility Layer)
 * Allows the UI at https://abhishek-p-v.github.io/scamshield-1930/ to work
 * interactively without a Python server, while automatically deferring to the
 * real FastAPI backend whenever running via `python run.py` or Render/cloud hosting.
 */
(function () {
  const isStaticHost =
    window.location.hostname.endsWith('github.io') ||
    window.location.protocol === 'file:';

  window.__IS_STATIC_HOST__ = isStaticHost;

  if (!isStaticHost) {
    // Running on FastAPI / Uvicorn (local or cloud): keep native fetch untouched.
    return;
  }

  const STORAGE_SCANS_KEY = 'scamshield_static_scans_v1';
  const STORAGE_COMPLAINTS_KEY = 'scamshield_static_complaints_v2';
  const STORAGE_USERS_KEY = 'scamshield_static_users_v1';
  const STORAGE_SESSIONS_KEY = 'scamshield_static_sessions_v1';
  const STORAGE_LOGIN_LOGS_KEY = 'scamshield_static_login_logs_v1';
  const STORAGE_VICTIM_CONTACTS_KEY = 'scamshield_static_contacts_v1';

  function getStoredLoginLogs() {
    try {
      const raw = localStorage.getItem(STORAGE_LOGIN_LOGS_KEY);
      if (raw) return JSON.parse(raw);
    } catch (e) {}
    return [];
  }

  function appendLoginLog(entry) {
    const logs = getStoredLoginLogs();
    logs.unshift(Object.assign({
      id: logs.length + 1,
      timestamp: new Date().toLocaleString(),
      ip_address: '127.0.0.1'
    }, entry));
    try { localStorage.setItem(STORAGE_LOGIN_LOGS_KEY, JSON.stringify(logs.slice(0, 100))); } catch (e) {}
  }

  function getStoredContacts() {
    try {
      const raw = localStorage.getItem(STORAGE_VICTIM_CONTACTS_KEY);
      if (raw) return JSON.parse(raw);
    } catch (e) {}
    return [];
  }

  function appendVictimContact(entry) {
    const list = getStoredContacts();
    const cid = list.length + 1;
    list.unshift(Object.assign({ contact_id: cid, timestamp: new Date().toLocaleString() }, entry));
    try { localStorage.setItem(STORAGE_VICTIM_CONTACTS_KEY, JSON.stringify(list)); } catch (e) {}
    return cid;
  }

  function getStoredUsers() {
    try {
      const raw = localStorage.getItem(STORAGE_USERS_KEY);
      if (raw) return JSON.parse(raw);
    } catch (e) {}
    return [
      { id: 1, username: 'admin', password: 'Admin@1930', full_name: 'System Administrator', role: 'admin', is_active: 1 },
      { id: 2, username: 'officer', password: 'Officer@1930', full_name: 'Cyber Cell 1930 Officer', role: 'officer', is_active: 1 },
      { id: 3, username: 'citizen', password: 'Citizen@1930', full_name: 'Kiran Kumar (Citizen)', role: 'citizen', is_active: 1 }
    ];
  }

  function saveUsers(users) {
    try { localStorage.setItem(STORAGE_USERS_KEY, JSON.stringify(users)); } catch (e) {}
  }

  function getStoredSessions() {
    try {
      const raw = localStorage.getItem(STORAGE_SESSIONS_KEY);
      if (raw) return JSON.parse(raw);
    } catch (e) {}
    return {};
  }

  function saveSessions(sessions) {
    try { localStorage.setItem(STORAGE_SESSIONS_KEY, JSON.stringify(sessions)); } catch (e) {}
  }

  function getStoredComplaints() {
    try {
      const raw = localStorage.getItem(STORAGE_COMPLAINTS_KEY);
      if (raw) return JSON.parse(raw);
    } catch (e) {}
    return [
      {
        complaint_id: 1,
        timestamp: 'Demo Seed',
        incident_type: 'UPI Payment / QR Scam',
        complainant_name: 'Kiran Kumar',
        complainant_phone: '9876543210',
        victim_bank_wallet: 'SBI / PhonePe',
        transaction_id_utr: 'UTR490218931204',
        amount_lost: 18500,
        suspect_details: '9812345678 (UPI: scammer@okaxis)',
        incident_narrative: 'Electricity bill cutoff scam via remote app.',
        status: 'DRAFT_GENERATED'
      }
    ];
  }

  function saveComplaints(list) {
    try { localStorage.setItem(STORAGE_COMPLAINTS_KEY, JSON.stringify(list)); } catch (e) {}
  }

  const LEGIT_DOMAINS = [
    'gov.in', 'nic.in', 'onlinesbi.sbi', 'sbi.co.in', 'hdfcbank.com',
    'icicibank.com', 'axisbank.com', 'punjabnationalbank.in', 'canarabank.com',
    'bescom.karnataka.gov.in', 'kptcl.karnataka.gov.in', 'cybercrime.gov.in',
    'npci.org.in', 'rbi.org.in', 'incometax.gov.in', 'uidai.gov.in',
    'google.com', 'microsoft.com', 'apple.com', 'amazon.in'
  ];

  const HIGH_RISK_TLDS = new Set([
    'top', 'xyz', 'online', 'cc', 'club', 'buzz', 'work', 'icu',
    'link', 'rest', 'click', 'gq', 'cf', 'tk', 'ml', 'ga', 'fit', 'live'
  ]);

  const SHORTENING_DOMAINS = [
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd',
    'buff.ly', 'adf.ly', 'bit.do', 'cutt.ly', 'shorturl.at'
  ];

  const PHISHING_KEYWORDS = [
    'login', 'verify', 'signin', 'banking', 'netbanking', 'secure', 'update',
    'account', 'password', 'upi', 'paytm', 'gpay', 'free', 'bonus', 'claim',
    'kyc', 'refund', 'lottery', 'gift', 'wallet', 'recover', 'authenticate',
    'bill', 'disconnect', 'suspend', 'aadhaar', 'pancard', 'cashback', 'rebate'
  ];

  const MALWARE_EXTS = ['.apk', '.exe', '.msi', '.bat', '.scr', '.zip', '.rar', '.jar'];

  function getStoredScans() {
    try {
      const raw = localStorage.getItem(STORAGE_SCANS_KEY);
      if (raw) return JSON.parse(raw);
    } catch (e) {}
    return [
      {
        id: 3,
        timestamp: 'Demo Seed',
        target_type: 'Message',
        content: 'Your electricity bill payment of INR 840 was successful. Transaction ID: TXN490218.',
        detected_language: 'en',
        is_scam: 0,
        verdict: 'LIKELY LEGITIMATE',
        confidence: 0.05,
        category: 'Legitimate / Benign Message',
        red_flags: ['Standard interpersonal or verified transactional communication pattern'],
        spoken_summary: 'Verified: This message appears legitimate with a low risk score of 5%.'
      },
      {
        id: 2,
        timestamp: 'Demo Seed',
        target_type: 'Message',
        content: 'നിങ്ങളുടെ SBI അക്കൗണ്ട് താൽക്കാലികമായി ബ്ലോക്ക് ചെയ്തിരിക്കുന്നു. http://192.168.1.10/sbi-verify',
        detected_language: 'ml',
        is_scam: 1,
        verdict: 'SCAM / FRAUD DETECTED',
        confidence: 0.99,
        category: 'Fake Bank KYC / Account Block',
        red_flags: ['Artificial urgency pressure', 'Requests KYC/PAN update', 'Uses raw IP address in link'],
        spoken_summary: 'മുന്നറിയിപ്പ്! ഇത് 99 ശതമാനം സാധ്യതയുള്ള ഒരു സൈബർ തട്ടിപ്പ് സന്ദേശമാണ്.'
      },
      {
        id: 1,
        timestamp: 'Demo Seed',
        target_type: 'Message',
        content: 'ಪ್ರಿಯ ಗ್ರಾಹಕರೇ, ನಿಮ್ಮ ವಿದ್ಯುತ್ ಬಿಲ್ ಪಾವತಿಯಾಗಿಲ್ಲ. ಇಂದು ರಾತ್ರಿ 9:30 ಕ್ಕೆ ಸಂಪರ್ಕ ಕಡಿತಗೊಳ್ಳುತ್ತದೆ: 9876543210',
        detected_language: 'kn',
        is_scam: 1,
        verdict: 'SCAM / FRAUD DETECTED',
        confidence: 0.99,
        category: 'Electricity Bill Cutoff Scam',
        red_flags: ['Artificial urgency pressure', 'Directs victim to unofficial mobile contact: 9876543210'],
        spoken_summary: 'ಎಚ್ಚರಿಕೆ! ಇದು ಶೇಕಡಾ 99 ರಷ್ಟು ಸೈಬರ್ ವಂಚನೆ ಸಂದೇಶವಾಗಿದೆ.'
      }
    ];
  }

  function saveScanRecord(entry) {
    const scans = getStoredScans();
    const nextId = scans.length > 0 ? Math.max(...scans.map(s => s.id || 0)) + 1 : 1;
    const record = Object.assign({ id: nextId, timestamp: new Date().toLocaleString() }, entry);
    scans.unshift(record);
    try {
      localStorage.setItem(STORAGE_SCANS_KEY, JSON.stringify(scans.slice(0, 30)));
    } catch (e) {}
    return record.id;
  }

  function getComplaintCount() {
    return getStoredComplaints().length;
  }

  function incrementComplaintCount() {
    return getStoredComplaints().length + 1;
  }

  function inspectUrlLocal(rawUrl, lang) {
    lang = (lang || 'en').toLowerCase();
    const rawInput = (rawUrl || '').trim();
    let urlClean = rawInput;
    if (!/^[a-zA-Z0-9+.-]+:\/\//.test(urlClean)) {
      urlClean = 'http://' + urlClean;
    }

    let hostname = '';
    let scheme = 'http';
    let path = '';
    let query = '';
    try {
      const parsed = new URL(urlClean);
      scheme = parsed.protocol.replace(':', '').toLowerCase();
      hostname = (parsed.hostname || '').toLowerCase();
      path = (parsed.pathname || '').toLowerCase();
      query = (parsed.search || '').toLowerCase();
    } catch (e) {
      hostname = urlClean.split('/')[2] || urlClean;
    }

    const fullText = urlClean.toLowerCase();
    const hasIp = /^(\d{1,3}\.){3}\d{1,3}$/.test(hostname);
    const numDots = (hostname.match(/\./g) || []).length;
    const numHyphens = (hostname.match(/-/g) || []).length;
    const hasAt = rawInput.includes('@');
    const isHttps = scheme === 'https';
    const isUpi = scheme === 'upi' || fullText.includes('upi://');
    const hasMalwareExt = MALWARE_EXTS.some(ext => path.endsWith(ext) || query.includes(ext));
    const isShortened = SHORTENING_DOMAINS.some(s => hostname.includes(s));
    const hasPunycode = hostname.includes('xn--');
    const tld = hostname.includes('.') ? hostname.split('.').pop() : '';
    const isHighRiskTld = HIGH_RISK_TLDS.has(tld);
    const foundKws = PHISHING_KEYWORDS.filter(k => fullText.includes(k));
    const isWhitelisted = LEGIT_DOMAINS.some(d => hostname === d || hostname.endsWith('.' + d));

    if (isWhitelisted && !hasAt && !hasMalwareExt) {
      const en = {
        verdict: 'VERIFIED LEGITIMATE / SAFE',
        fraud_type: 'Verified Official Domain',
        risk_title: 'Low Threat / Legitimate Enterprise Domain',
        risk_description: `The domain '${hostname}' belongs to an established government or banking institution. No phishing indicators were found.`,
        consequences: ['Standard encrypted communication with the authentic service.', 'No malicious redirection or credential harvesting detected.'],
        protective_actions: ['Verify the browser SSL padlock before signing in.', 'Never share OTPs or PINs with anyone.'],
        technical_flags: [`Verified domain (${hostname})`, `Protocol: ${isHttps ? 'HTTPS encrypted' : 'HTTP'}`],
        spoken_text: `The link for ${hostname} is a verified legitimate organization domain. It appears safe to open.`
      };
      const kn = {
        verdict: 'ಅಧಿಕೃತ / ಸುರಕ್ಷಿತ ಲಿಂಕ್',
        fraud_type: 'ಪರಿಶೀಲಿಸಲ್ಪಟ್ಟ ಅಧಿಕೃತ ವೆಬ್‌ಸೈಟ್',
        risk_title: 'ಸುರಕ್ಷಿತ ಅಧಿಕೃತ ಸಂಸ್ಥೆಯ ವೆಬ್‌ತಾಣ',
        risk_description: `'${hostname}' ಅಧಿಕೃತ ಸಂಸ್ಥೆ ಅಥವಾ ಸರ್ಕಾರಿ ಸೇವೆಗೆ ಸೇರಿದೆ. ಯಾವುದೇ ವಂಚನೆಯ ಲಕ್ಷಣಗಳು ಕಂಡುಬಂದಿಲ್ಲ.`,
        consequences: ['ಅಧಿಕೃತ ಸರ್ವರ್‌ನೊಂದಿಗೆ ಸುರಕ್ಷಿತ ಸಂವಹನ ನಡೆಯುತ್ತದೆ.', 'ಯಾವುದೇ ಮಾಹಿತಿ ಕಳ್ಳತನದ ಅಂಶಗಳಿಲ್ಲ.'],
        protective_actions: ['ಬ್ರೌಸರ್‌ನಲ್ಲಿ SSL ಸುರಕ್ಷತಾ ಬೀಗ ಪರಿಶೀಲಿಸಿ.', 'ಒಟಿಪಿ ಅಥವಾ ಯುಪಿಐ ಪಿನ್ ಯಾರೊಂದಿಗೂ ಹಂಚಿಕೊಳ್ಳಬೇಡಿ.'],
        technical_flags: [`ಅಧಿಕೃತ ಡೊಮೇನ್ (${hostname})`],
        spoken_text: `${hostname} ಲಿಂಕ್ ಅಧಿಕೃತ ಮತ್ತು ಸುರಕ್ಷಿತ ಸಂಸ್ಥೆಗೆ ಸೇರಿದೆ. ಇದನ್ನು ತೆರೆಯುವುದು ಸುರಕ್ಷಿತವಾಗಿದೆ.`
      };
      const ml = {
        verdict: 'ഔദ്യോഗിക / സുരക്ഷിത ലിങ്ക്',
        fraud_type: 'സ്ഥിരീകരിച്ച ഔദ്യോഗിക വെബ്സൈറ്റ്',
        risk_title: 'സുരക്ഷിതമായ ഔദ്യോഗിക ഡൊമെയ്ൻ',
        risk_description: `'${hostname}' അംഗീകൃത സ്ഥാപനത്തിന്റെയോ സർക്കാർ ഏജൻസിയുടെയോ ഔദ്യോഗിക വെബ്സൈറ്റാണ്.`,
        consequences: ['യഥാർത്ഥ സെർവറുമായി സുരക്ഷിത ആശയവിനിമയം.', 'ഫിഷിംഗ് ലക്ഷണങ്ങളൊന്നും കണ്ടെത്തിയിട്ടില്ല.'],
        protective_actions: ['ബ്രൗസറിൽ SSL സുരക്ഷാ ചിഹ്നം ഉറപ്പാക്കുക.', 'ഒടിപിയോ പിൻ നമ്പറോ ആരുമായും പങ്കിടരുത്.'],
        technical_flags: [`അംഗീകൃത ഡൊമെയ്ൻ (${hostname})`],
        spoken_text: `${hostname} എന്ന ലിങ്ക് ഔദ്യോഗികവും സുരക്ഷിതവുമായ സ്ഥാപനത്തിന്റേതാണ്.`
      };
      const translations = { en, kn, ml };
      const chosen = translations[lang] || en;
      return {
        url: rawInput, hostname, is_fraud: false, risk_score: 5, severity: 'NORMAL',
        selected_language: lang, verdict: chosen.verdict, fraud_type: chosen.fraud_type,
        opening_risk: { title: chosen.risk_title, description: chosen.risk_description, consequences: chosen.consequences },
        protective_actions: chosen.protective_actions, technical_flags: chosen.technical_flags,
        spoken_text: chosen.spoken_text, translations
      };
    }

    let risk = 15;
    const fEn = [], fKn = [], fMl = [];
    if (hasIp) {
      risk += 45;
      fEn.push('Uses raw numerical IP address instead of registered domain name');
      fKn.push('ನೋಂದಾಯಿತ ಡೊಮೇನ್ ಬದಲಿಗೆ ನೇರ ಐಪಿ (IP) ವಿಳಾಸ ಬಳಸಲಾಗಿದೆ');
      fMl.push('രജിസ്റ്റർ ചെയ്ത ഡൊമെയ്‌ന് പകരം നേരിട്ടുള്ള IP വിലാസം ഉപയോഗിക്കുന്നു');
    }
    if (hasMalwareExt) {
      risk += 55;
      fEn.push('Directly links to executable / Android Package (.apk / .exe) download');
      fKn.push('ನೇರವಾಗಿ ಅಪಾಯಕಾರಿ ಆ್ಯಪ್ (.apk / .exe) ಡೌನ್‌ಲೋಡ್ ಲಿಂಕ್ ಹೊಂದಿದೆ');
      fMl.push('അപകടകരമായ ആൻഡ്രോയിഡ് ആപ്പ് (.apk) നേരിട്ട് ഡൗൺലോഡ് ചെയ്യുന്നു');
    }
    if (isUpi) {
      risk += 45;
      fEn.push('Uses direct UPI payment protocol (upi://pay) triggering automated debit');
      fKn.push('ನೇರ ಯುಪಿಐ ಪಾವತಿ ಪ್ರೋಟೋಕಾಲ್ ಹೊಂದಿದೆ');
      fMl.push('നേരിട്ടുള്ള യുപിഐ പേയ്‌മെന്റ് ലിങ്ക് വഴി പണം പിൻവലിക്കാൻ ശ്രമിക്കുന്നു');
    }
    if (isHighRiskTld) {
      risk += 25;
      fEn.push(`High-risk disposable top-level domain (.${tld})`);
      fKn.push(`ಅಪಾಯಕಾರಿ ತಾತ್ಕಾಲಿಕ ಡೊಮೇನ್ (.${tld}) ಬಳಸಲಾಗಿದೆ`);
      fMl.push(`സുരക്ഷ കുറഞ്ഞ ഡൊമെയ്ൻ (.${tld}) ഉപയോഗിച്ചിരിക്കുന്നു`);
    }
    if (foundKws.length > 0) {
      risk += Math.min(foundKws.length * 16, 40);
      const kStr = foundKws.slice(0, 4).join(', ');
      fEn.push(`Contains credential/phishing terms: '${kStr}'`);
      fKn.push(`ಪಾಸ್‌ವರ್ಡ್ ಮತ್ತು ಮಾಹಿತಿ ಕದಿಯುವ ಪದಗಳನ್ನು ಒಳಗೊಂಡಿದೆ: '${kStr}'`);
      fMl.push(`രഹസ്യ വിവരങ്ങൾ ചോർത്തുന്ന വാക്കുകൾ അടങ്ങിയിരിക്കുന്നു: '${kStr}'`);
    }
    if (hasAt) { risk += 35; fEn.push("Contains '@' deceptive redirect"); fKn.push("'@' ಚಿಹ್ನೆಯ ಮೋಸದ ರೀಡೈರೆಕ್ಟ್"); fMl.push("'@' ചിഹ്നം ഉപയോഗിച്ചുള്ള വഴിതിരിച്ചുവിടൽ"); }
    if (numDots > 3) { risk += 20; fEn.push(`Excessive subdomains (${numDots})`); fKn.push(`ಹೆಚ್ಚುವರಿ ಉಪ-ಡೊಮೇನ್‌ಗಳು (${numDots})`); fMl.push(`അമിതമായ സബ്-ഡൊമെയ്‌നുകൾ (${numDots})`); }
    if (numHyphens >= 2) { risk += 18; fEn.push(`Brand typosquatting (${numHyphens} hyphens)`); fKn.push('ನಕಲಿ ಬ್ರ್ಯಾಂಡ್ ಹೆಸರಿನ ಹೈಫನ್ ವಿನ್ಯಾಸ'); fMl.push('വ്യാജ ബ്രാൻഡ് പേര് അനുകരണം'); }
    if (isShortened) { risk += 20; fEn.push('URL shortener concealing destination'); fKn.push('ಅಸಲಿ ತಾಣ ಮುಚ್ಚಿಡುವ ಶಾರ್ಟ್-ಲಿಂಕ್'); fMl.push('ചുരുക്കിയ ലിങ്ക്'); }
    if (hasPunycode) { risk += 35; fEn.push('Punycode homograph spoofing'); fKn.push('ಪ್ಯುನಿಕೋಡ್ ನಕಲಿ ಅಕ್ಷರ ಬಳಕೆ'); fMl.push('പ്യൂണികോഡ് തട്ടിപ്പ്'); }
    if (!isHttps && !isUpi) { risk += 15; fEn.push('Unencrypted HTTP connection'); fKn.push('ಅಸುರಕ್ಷಿತ HTTP ಸಂಪರ್ಕ'); fMl.push('സുരക്ഷിതമല്ലാത്ത HTTP കണക്ഷൻ'); }

    risk = Math.min(Math.max(risk, 10), 99);
    const severity = risk >= 60 ? 'CRITICAL' : (risk >= 35 ? 'HIGH' : 'NORMAL');
    const isFraud = risk >= 35;

    let en, kn, ml;
    if (hasMalwareExt || (fullText.includes('download') && (fullText.includes('app') || fullText.includes('support')))) {
      en = {
        verdict: 'FRAUDULENT / MALICIOUS LINK', fraud_type: 'Malicious APK / Trojan Sideloading Trap',
        risk_title: 'Remote Access Trojan & SMS Stealer Installation',
        risk_description: 'Opening this link prompts you to download an untrusted .apk package disguised as customer support, allowing attackers to intercept OTPs and drain your bank account.',
        consequences: ['Steals 2FA OTP SMS messages secretly.', 'Grants remote control over your banking apps.'],
        protective_actions: ['⛔ DO NOT open or install any .apk/.exe file.', '📞 Call Helpline 1930 if any unauthorized debit happened.'],
        technical_flags: fEn,
        spoken_text: `Warning! Malicious APK trap detected with ${risk} percent risk. Opening this link can steal your OTPs and control your phone. Do not open this link.`
      };
      kn = {
        verdict: 'ವಂಚನೆ / ಅಪಾಯಕಾರಿ ಮಾಲ್‌ವೇರ್ ಲಿಂಕ್', fraud_type: 'ನಕಲಿ ಆ್ಯಪ್ (APK) ಡೌನ್‌ಲೋಡ್ ಬಲೆ',
        risk_title: 'ಬ್ಯಾಂಕಿಂಗ್ ಒಟಿಪಿ ಕದಿಯುವ ಅಪಾಯಕಾರಿ ಆ್ಯಪ್',
        risk_description: 'ಈ ಲಿಂಕ್ ತೆರೆದರೆ ನಿಮ್ಮ ಮೊಬೈಲಿಗೆ ನಕಲಿ ಆ್ಯಪ್ (.apk) ಡೌನ್‌ಲೋಡ್ ಆಗಿ ನಿಮ್ಮ ಒಟಿಪಿ ಮತ್ತು ಬ್ಯಾಂಕ್ ಖಾತೆಯ ಮಾಹಿತಿ ಕಳ್ಳತನವಾಗುತ್ತದೆ.',
        consequences: ['ಬ್ಯಾಂಕಿಂಗ್ ಒಟಿಪಿ ಸಂದೇಶಗಳನ್ನು ರಹಸ್ಯವಾಗಿ ಕದಿಯುತ್ತದೆ.', 'ಮೊಬೈಲ್ ಪರದೆಯ ಮೇಲೆ ರಿಮೋಟ್ ನಿಯಂತ್ರಣ ಪಡೆಯುತ್ತದೆ.'],
        protective_actions: ['⛔ ಯಾವುದೇ ಆ್ಯಪ್ ಡೌನ್‌ಲೋಡ್ ಅಥವಾ ಇನ್‌ಸ್ಟಾಲ್ ಮಾಡಬೇಡಿ.', '📞 ಹಣ ಕಡಿತವಾಗಿದ್ದರೆ ತಕ್ಷಣ 1930 ಗೆ ಕರೆ ಮಾಡಿ.'],
        technical_flags: fKn,
        spoken_text: `ಎಚ್ಚರಿಕೆ! ಇದು ಶೇಕಡಾ ${risk} ರಷ್ಟು ಅಪಾಯವಿರುವ ನಕಲಿ ಆ್ಯಪ್ ವಂಚನೆಯ ಲಿಂಕ್. ಈ ಲಿಂಕ್ ತೆರೆದರೆ ನಿಮ್ಮ ಒಟಿಪಿ ಕಳ್ಳತನವಾಗುತ್ತದೆ. ದಯವಿಟ್ಟು ಕ್ಲಿಕ್ ಮಾಡಬೇಡಿ.`
      };
      ml = {
        verdict: 'വ്യാജ / അപകടകരമായ മാൽവെയർ ലിങ്ക്', fraud_type: 'വ്യാജ ആപ്പ് (APK) ഡൗൺലോഡ് തട്ടിപ്പ്',
        risk_title: 'ബാങ്കിംഗ് ഒടിപി ചോർത്തുന്ന അപകടകരമായ ആപ്പ്',
        risk_description: 'ഈ ലിങ്ക് തുറന്നാൽ വ്യാജ ആൻഡ്രോയിഡ് ആപ്പ് (.apk) ഡൗൺലോഡ് ആകുകയും നിങ്ങളുടെ ഒടിപികളും പണവും നഷ്ടപ്പെടുകയും ചെയ്യും.',
        consequences: ['ബാങ്കിംഗ് ഒടിപി സന്ദേശങ്ങൾ രഹസ്യമായി ചോർത്തുന്നു.', 'ഫോൺ വിദൂരമായി നിയന്ത്രിക്കാൻ അനുമതി നൽകുന്നു.'],
        protective_actions: ['⛔ ആപ്പുകൾ ഡൗൺലോഡ് ചെയ്യുകയോ ഇൻസ്റ്റാൾ ചെയ്യുകയോ ചെയ്യരുത്.', '📞 പണം നഷ്ടപ്പെട്ടാൽ 1930-ൽ വിളിക്കുക.'],
        technical_flags: fMl,
        spoken_text: `മുന്നറിയിപ്പ്! ഇത് ${risk} ശതമാനം അപകടസാധ്യതയുള്ള വ്യാജ ആപ്പ് ലിങ്കാണ്. ഈ ലിങ്കിൽ ക്ലിക്ക് ചെയ്യരുത്.`
      };
    } else if (isUpi || ['cashback', 'refund', 'rebate', 'reward', 'lottery'].some(k => fullText.includes(k))) {
      en = {
        verdict: 'FRAUDULENT / MALICIOUS LINK', fraud_type: 'UPI Payment Drain / Reverse Collect Scam',
        risk_title: 'Deceptive UPI Debit Request (Reverse Collect Trap)',
        risk_description: 'Opening this link launches a pre-filled UPI payment request disguised as a refund or cashback. Entering your UPI PIN immediately debits your bank account.',
        consequences: ['Immediate unauthorized money deduction from your bank.', 'UPI PIN is only for sending money, never for receiving refunds.'],
        protective_actions: ['⛔ DO NOT enter your UPI PIN.', '📞 Call Helpline 1930 immediately if money was debited.'],
        technical_flags: fEn,
        spoken_text: `Warning! UPI reverse collect trap detected with ${risk} percent risk. Entering your UPI PIN will deduct money from your account. Do not open this link.`
      };
      kn = {
        verdict: 'ವಂಚನೆ / ಅಪಾಯಕಾರಿ ಯುಪಿಐ ಲಿಂಕ್', fraud_type: 'ಯುಪಿಐ ಹಣ ಕಡಿತಗೊಳಿಸುವ ಮೋಸದ ಬಲೆ',
        risk_title: 'ನಕಲಿ ರಿಫಂಡ್ ಹೆಸರಿನಲ್ಲಿ ಹಣ ಕಡಿತದ ಅಪಾಯ',
        risk_description: 'ಹಣ ವಾಪಸ್ ಬರುತ್ತದೆ ಎಂದು ನಂಬಿಸಿ ಯುಪಿಐ ಪಿನ್ ಹಾಕಲು ಕೇಳಲಾಗುತ್ತದೆ. ಪಿನ್ ಹಾಕಿದರೆ ನಿಮ್ಮ ಖಾತೆಯಿಂದ ಹಣ ಕಡಿತವಾಗುತ್ತದೆ.',
        consequences: ['ಬ್ಯಾಂಕ್ ಖಾತೆಯಿಂದ ತಕ್ಷಣ ಹಣ ಕಡಿತಗೊಳ್ಳುತ್ತದೆ.', 'ಹಣ ಪಡೆಯಲು ಯುಪಿಐ ಪಿನ್ ಅಗತ್ಯವಿಲ್ಲ.'],
        protective_actions: ['⛔ ಯುಪಿಐ ಪಿನ್ ನಮೂದಿಸಬೇಡಿ.', '📞 ಹಣ ಕಡಿತವಾಗಿದ್ದರೆ ತಕ್ಷಣ 1930 ಗೆ ಕರೆ ಮಾಡಿ.'],
        technical_flags: fKn,
        spoken_text: `ಎಚ್ಚರಿಕೆ! ಇದು ಶೇಕಡಾ ${risk} ರಷ್ಟು ಅಪಾಯವಿರುವ ಯುಪಿಐ ವಂಚನೆಯ ಲಿಂಕ್. ಯುಪಿಐ ಪಿನ್ ಹಾಕಿದರೆ ಹಣ ಕಡಿತವಾಗುತ್ತದೆ.`
      };
      ml = {
        verdict: 'വ്യാജ / അപകടകരമായ യുപിഐ ലിങ്ക്', fraud_type: 'യുപിഐ പണം തട്ടൽ ലിങ്ക്',
        risk_title: 'വ്യാജ റീഫണ്ട് നൽകി പണം തട്ടാനുള്ള കെണി',
        risk_description: 'റീഫണ്ട് ലഭിക്കുമെന്ന് വിശ്വസിപ്പിച്ച് യുപിഐ പിൻ നൽകാൻ ആവശ്യപ്പെടുന്നു. പിൻ നൽകിയാൽ അക്കൗണ്ടിൽ നിന്ന് പണം നഷ്ടപ്പെടും.',
        consequences: ['ബാങ്ക് അക്കൗണ്ടിൽ നിന്ന് തൽക്ഷണം പണം നഷ്ടപ്പെടുന്നു.', 'പണം സ്വീകരിക്കാൻ യുപിഐ പിൻ ആവശ്യമില്ല.'],
        protective_actions: ['⛔ യുപിഐ പിൻ അടിക്കരുത്.', '📞 പണം നഷ്ടപ്പെട്ടാൽ 1930-ൽ വിളിക്കുക.'],
        technical_flags: fMl,
        spoken_text: `മുന്നറിയിപ്പ്! ഇതൊരു യുപിഐ പണം തട്ടൽ ലിങ്കാണ്. അപകടസാധ്യത ${risk} ശതമാനം. യുപിഐ പിൻ നൽകരുത്.`
      };
    } else if (['bill', 'bescom', 'power', 'electricity', 'kptcl', 'disconnect'].some(k => fullText.includes(k))) {
      en = {
        verdict: 'FRAUDULENT / MALICIOUS LINK', fraud_type: 'Electricity Bill Disconnection Phishing Scam',
        risk_title: 'Fake Utility Gateway & Urgent Disconnection Trap',
        risk_description: 'Spoofs an electricity board portal using power cutoff panic to steal your card details or divert bill payments to fraudsters.',
        consequences: ['Direct loss of payment amount to fraudsters.', 'Debit/credit card details harvested for unauthorized charges.'],
        protective_actions: ['⛔ DO NOT pay on this link.', '📞 Verify bill status via official electricity helpline 1912.'],
        technical_flags: fEn,
        spoken_text: `Warning! Electricity bill phishing link detected with ${risk} percent risk. Do not open or pay via this link.`
      };
      kn = {
        verdict: 'ವಂಚನೆ / ನಕಲಿ ವಿದ್ಯುತ್ ಬಿಲ್ ಲಿಂಕ್', fraud_type: 'ವಿದ್ಯುತ್ ಸಂಪರ್ಕ ಕಡಿತ ವಂಚನೆಯ ನಕಲಿ ಪೋರ್ಟಲ್',
        risk_title: 'ವಿದ್ಯುತ್ ಕಡಿತದ ಬೆದರಿಕೆ ಹಾಕಿ ಹಣ ಲೂಟಿ ಮಾಡುವ ಬಲೆ',
        risk_description: 'ಇಂದು ರಾತ್ರಿ ಕರೆಂಟ್ ಕಟ್ ಆಗುತ್ತದೆ ಎಂದು ಭಯ ಹುಟ್ಟಿಸಿ ನಿಮ್ಮ ಬ್ಯಾಂಕ್ ವಿವರ ಮತ್ತು ಹಣವನ್ನು ಕದಿಯಲು ರಚಿಸಿದ ನಕಲಿ ಲಿಂಕ್ ಇದು.',
        consequences: ['ನೀವು ಪಾವತಿಸುವ ಹಣ ವಂಚಕರ ಖಾತೆಗೆ ಹೋಗುತ್ತದೆ.', 'ಕಾರ್ಡ್ ಮತ್ತು ನೆಟ್‌ಬ್ಯಾಂಕಿಂಗ್ ವಿವರಗಳು ಕಳ್ಳತನವಾಗುತ್ತವೆ.'],
        protective_actions: ['⛔ ಈ ಲಿಂಕ್‌ನಲ್ಲಿ ಬಿಲ್ ಪಾವತಿಸಬೇಡಿ.', '📞 ಅಧಿಕೃತ 1912 ಸಹಾಯವಾಣಿಗೆ ಕರೆ ಮಾಡಿ.'],
        technical_flags: fKn,
        spoken_text: `ಎಚ್ಚರಿಕೆ! ಇದು ಶೇಕಡಾ ${risk} ರಷ್ಟು ಅಪಾಯವಿರುವ ವಿದ್ಯುತ್ ಬಿಲ್ ವಂಚನೆಯ ನಕಲಿ ಲಿಂಕ್ ಆಗಿದೆ. ದಯವಿಟ್ಟು ಕ್ಲಿಕ್ ಮಾಡಬೇಡಿ.`
      };
      ml = {
        verdict: 'വ്യാജ / അപകടകരമായ വൈദ്യുതി ബിൽ ലിങ്ക്', fraud_type: 'വൈദ്യുതി വിച്ഛേദിക്കൽ വ്യാജ ബിൽ തട്ടിപ്പ്',
        risk_title: 'വൈദ്യുതി ബന്ധം വിച്ഛേദിക്കുമെന്ന് ഭീഷണിപ്പെടുത്തിയുള്ള തട്ടിപ്പ്',
        risk_description: 'വൈദ്യുതി വിച്ഛേദിക്കുമെന്ന് ഭീഷണിപ്പെടുത്തി പണം തട്ടാനും ബാങ്ക് കാർഡ് വിവരങ്ങൾ ചോർത്താനും ഉണ്ടാക്കിയ വ്യാജ ലിങ്കാണിത്.',
        consequences: ['പണം നേരിട്ട് തട്ടിപ്പുകാരുടെ അക്കൗണ്ടിലേക്ക് പോകുന്നു.', 'ബാങ്കിംഗ് കാർഡ് വിവരങ്ങൾ ചോർത്തപ്പെടുന്നു.'],
        protective_actions: ['⛔ ഈ ലിങ്ക് വഴി പണമടയ്ക്കരുത്.', '📞 ഔദ്യോഗിക 1912 നമ്പറിൽ വിളിക്കുക.'],
        technical_flags: fMl,
        spoken_text: `മുന്നറിയിപ്പ്! ഇത് ${risk} ശതമാനം അപകടസാധ്യതയുള്ള വ്യാജ വൈദ്യുതി ബിൽ ലിങ്കാണ്. ഇതിൽ ക്ലിക്ക് ചെയ്യരുത്.`
      };
    } else {
      en = {
        verdict: isFraud ? 'FRAUDULENT / MALICIOUS LINK' : 'LIKELY BENIGN',
        fraud_type: hasIp || foundKws.length ? 'Fake Banking & Credential Harvesting Phishing' : 'Unverified Redirector Risk',
        risk_title: 'Credential Theft & Account Takeover (Phishing)',
        risk_description: 'Opening this link directs you to an unverified or counterfeit login/KYC portal where entered passwords, OTPs, PAN, or card PINs are captured directly by cybercriminals.',
        consequences: ['Captures netbanking passwords, OTPs, and PINs.', 'Enables unauthorized bank transfers and identity theft.'],
        protective_actions: ['⛔ DO NOT open this link or enter banking details.', '🏦 Type your official bank URL manually instead.', '📞 Call Helpline 1930 if credentials or money were compromised.'],
        technical_flags: fEn.length ? fEn : ['Standard domain structure'],
        spoken_text: `Warning! This link has been identified as a ${isFraud ? 'fraudulent phishing portal' : 'low-risk link'} with a risk score of ${risk} percent. Do not enter passwords or OTPs.`
      };
      kn = {
        verdict: isFraud ? 'ವಂಚನೆ / ನಕಲಿ ಬ್ಯಾಂಕಿಂಗ್ ಫಿಶಿಂಗ್ ಲಿಂಕ್' : 'ಕಡಿಮೆ ಅಪಾಯದ ಲಿಂಕ್',
        fraud_type: 'ನಕಲಿ ಬ್ಯಾಂಕಿಂಗ್ ಪುಟ ಮತ್ತು ಮಾಹಿತಿ ಕಳ್ಳತನ (Phishing)',
        risk_title: 'ಪಾಸ್‌ವರ್ಡ್, ಒಟಿಪಿ ಮತ್ತು ಬ್ಯಾಂಕ್ ಖಾತೆ ಹ್ಯಾಕಿಂಗ್ ಅಪಾಯ',
        risk_description: 'ಈ ಲಿಂಕ್ ನಕಲಿ ಲಾಗಿನ್ ಅಥವಾ ಕೆವೈಸಿ ಪುಟಕ್ಕೆ ಕರೆದೊಯ್ಯುತ್ತದೆ. ನೀವು ನಮೂದಿಸುವ ಪಾಸ್‌ವರ್ಡ್, ಒಟಿಪಿ ಮತ್ತು ಪ್ಯಾನ್ ವಿವರಗಳನ್ನು ವಂಚಕರು ಕದಿಯುತ್ತಾರೆ.',
        consequences: ['ನೆಟ್‌ಬ್ಯಾಂಕಿಂಗ್ ಪಾಸ್‌ವರ್ಡ್ ಮತ್ತು ಒಟಿಪಿ ಕಳ್ಳತನ.', 'ಬ್ಯಾಂಕ್ ಖಾತೆಯಿಂದ ಅನಧಿಕೃತ ಹಣ ವರ್ಗಾವಣೆ ಅಪಾಯ.'],
        protective_actions: ['⛔ ನೆಟ್‌ಬ್ಯಾಂಕಿಂಗ್ ಪಾಸ್‌ವರ್ಡ್ ಅಥವಾ ಒಟಿಪಿ ನಮೂದಿಸಬೇಡಿ.', '📞 ವಿವರ ಹಂಚಿಕೊಂಡಿದ್ದರೆ ತಕ್ಷಣ 1930 ಗೆ ಕರೆ ಮಾಡಿ.'],
        technical_flags: fKn.length ? fKn : ['ಸಾಮಾನ್ಯ ಡೊಮೇನ್'],
        spoken_text: `ಎಚ್ಚರಿಕೆ! ಇದು ಶೇಕಡಾ ${risk} ರಷ್ಟು ಅಪಾಯವಿರುವ ನಕಲಿ ಬ್ಯಾಂಕಿಂಗ್ ಫಿಶಿಂಗ್ ಲಿಂಕ್ ಆಗಿದೆ. ದಯವಿಟ್ಟು ಪಾಸ್‌ವರ್ಡ್ ಅಥವಾ ಒಟಿಪಿ ನಮೂದಿಸಬೇಡಿ.`
      };
      ml = {
        verdict: isFraud ? 'വ്യാജ / അപകടകരമായ ബാങ്കിംഗ് ഫിഷിംഗ് ലിങ്ക്' : 'സുരക്ഷിതമായേക്കാവുന്ന ലിങ്ക്',
        fraud_type: 'വ്യാജ ബാങ്കിംഗ് പോർട്ടലും വിവര ചോർച്ചയും',
        risk_title: 'ക്രെഡൻഷ്യൽ മോഷണവും അക്കൗണ്ട് ഹാക്കിംഗും',
        risk_description: 'ഈ ലിങ്ക് ഒരു വ്യാജ ബാങ്ക് ലോഗിൻ അല്ലെങ്കിൽ കെവൈസി പേജിലേക്കാണ് നയിക്കുന്നത്. നിങ്ങൾ നൽകുന്ന പാസ്‌വേഡും ഒടിപിയും തട്ടിപ്പുകാർ ചോർത്തും.',
        consequences: ['നെറ്റ്ബാങ്കിംഗ് പാസ്‌വേഡുകളും ഒടിപിയും നഷ്ടപ്പെടുന്നു.', 'അക്കൗണ്ടിൽ നിന്ന് പണം തട്ടിയെടുക്കാൻ സാധ്യതയുണ്ട്.'],
        protective_actions: ['⛔ പാസ്‌വേഡ്, ഒടിപി, കാർഡ് പിൻ എന്നിവ നൽകരുത്.', '📞 വിവരങ്ങൾ നൽകിയെങ്കിൽ ഉടൻ 1930-ൽ വിളിക്കുക.'],
        technical_flags: fMl.length ? fMl : ['സാധാരണ ഡൊമെയ്ൻ'],
        spoken_text: `മുന്നറിയിപ്പ്! ഇതൊരു വ്യാജ ബാങ്കിംഗ് ഫിഷിംഗ് ലിങ്കാണ്. അപകടസാധ്യത ${risk} ശതമാനം. ബാങ്കിംഗ് വിവരങ്ങൾ നൽകരുത്.`
      };
    }

    const translations = { en, kn, ml };
    const chosen = translations[lang] || en;

    saveScanRecord({
      target_type: 'URL',
      content: rawInput,
      detected_language: lang,
      is_scam: isFraud ? 1 : 0,
      verdict: en.verdict,
      confidence: risk / 100,
      category: en.fraud_type,
      red_flags: en.technical_flags,
      spoken_summary: chosen.spoken_text
    });

    return {
      url: rawInput,
      hostname,
      is_fraud: isFraud,
      risk_score: risk,
      severity,
      selected_language: lang,
      verdict: chosen.verdict,
      fraud_type: chosen.fraud_type,
      opening_risk: {
        title: chosen.risk_title,
        description: chosen.risk_description,
        consequences: chosen.consequences
      },
      protective_actions: chosen.protective_actions,
      technical_flags: chosen.technical_flags,
      spoken_text: chosen.spoken_text,
      translations
    };
  }

  function analyzeMessageLocal(text, userLang) {
    const hasKn = /[\u0C80-\u0CFF]{3,}/.test(text);
    const hasMl = /[\u0D00-\u0D7F]{3,}/.test(text);
    const detectedLang = hasKn ? 'kn' : (hasMl ? 'ml' : 'en');
    const lang = (userLang || detectedLang || 'en').toLowerCase();

    const flagsEn = [];
    const flagsKn = [];
    const flagsMl = [];

    if (/immediately|urgent|tonight|9:30|disconnected|suspended|blocked|ತಕ್ಷಣ|ಇಂದು\s*ರಾತ್ರಿ|ಕಡಿತ|ഉടൻ|ഇന്ന്\s*രാത്രി|ബ്ലോക്ക്/i.test(text)) {
      flagsEn.push('Artificial urgency pressure threatening cutoff or account suspension');
      flagsKn.push('ಕೃತಕ ತುರ್ತು ಒತ್ತಡ (ವಿದ್ಯುತ್ ಕಡಿತ ಅಥವಾ ಖಾತೆ ನಿರ್ಬಂಧದ ಬೆದರಿಕೆ)');
      flagsMl.push('കൃത്രിമ അടിയന്തിരാവസ്ഥ (വൈദ്യുതി വിച്ഛേദിക്കുമെന്നോ അക്കൗണ്ട് ബ്ലോക്ക് ചെയ്യുമെന്നോ ഉള്ള ഭീഷണി)');
    }
    if (/upi|otp|cvv|kyc|pan|aadhaar|cashback|lottery|reward|earn|45,000|ಕೆವೈಸಿ|ಪ್ಯಾನ್|ಗಳಿಸಿ|കെവൈസി|പാൻ/i.test(text)) {
      flagsEn.push('Requests sensitive financial action (KYC, PAN, OTP, UPI PIN, or unrealistic reward)');
      flagsKn.push('ಗೌಪ್ಯ ಮಾಹಿತಿ ಅಥವಾ ಹಣದ ಆಮಿಷ ವಿನಂತಿ (ಕೆವೈಸಿ, ಪ್ಯಾನ್, ಒಟಿಪಿ)');
      flagsMl.push('രഹസ്യ വിവരങ്ങൾ അല്ലെങ്കിൽ പണം ആവശ്യപ്പെടുന്നു (കെവൈസി, പാൻ, ഒടിപി)');
    }
    const phoneMatch = text.match(/\b(?:(?:\+91|0)?[6-9]\d{9})\b/);
    if (phoneMatch) {
      flagsEn.push(`Directs victim to call unofficial mobile contact: ${phoneMatch[0]}`);
      flagsKn.push(`ಅನಧಿಕೃತ ಮೊಬೈಲ್ ಸಂಖ್ಯೆಗೆ ಕರೆ ಮಾಡಲು ಸೂಚಿಸಲಾಗಿದೆ (${phoneMatch[0]})`);
      flagsMl.push(`അനധികൃത മൊബൈൽ നമ്പറിലേക്ക് വിളിക്കാൻ ആവശ്യപ്പെടുന്നു (${phoneMatch[0]})`);
    }

    const urlMatch = text.match(/https?:\/\/[^\s]+|upi:\/\/[^\s]+|[a-zA-Z0-9-]+\.(?:top|online|cc|xyz|club)[^\s]*/i);
    let embeddedLink = null;
    if (urlMatch) {
      embeddedLink = inspectUrlLocal(urlMatch[0], lang);
      if (embeddedLink.risk_score >= 35) {
        flagsEn.push(`Malicious/Unverified link detected: ${urlMatch[0]}`);
        flagsKn.push(`ಅನುಮಾನಾಸ್ಪದ ನಕಲಿ ಲಿಂಕ್ ಪತ್ತೆಯಾಗಿದೆ: ${urlMatch[0]}`);
        flagsMl.push(`സംശയാസ്പദമായ വ്യാജ ലിങ്ക് കണ്ടെത്തി: ${urlMatch[0]}`);
      }
    }

    const isScam = flagsEn.length >= 2 || (flagsEn.length === 1 && embeddedLink && embeddedLink.risk_score >= 60);
    const confidence = isScam ? Math.min(0.72 + flagsEn.length * 0.09, 0.99) : 0.06;
    const confPct = Math.round(confidence * 100);
    const severity = isScam && confidence >= 0.8 ? 'CRITICAL' : (isScam ? 'HIGH' : 'NORMAL');

    let catEn = 'Legitimate / Benign Message', catKn = 'ಸುರಕ್ಷಿತ ಅಧಿಕೃತ ಸಂದೇಶ', catMl = 'സുരക്ഷിത സന്ദേശം';
    if (isScam) {
      if (/electricity|power|bescom|kseb|ವಿದ್ಯುತ್|വൈദ്യുതി/i.test(text)) {
        catEn = 'Electricity Bill Cutoff Scam'; catKn = 'ವಿದ್ಯುತ್ ಬಿಲ್ ಕಡಿತ ವಂಚನೆ'; catMl = 'വൈദ്യുതി ബിൽ വിച്ഛേദിക്കൽ തട്ടിപ്പ്';
      } else if (/bank|sbi|kyc|pan|account|ಬ್ಯಾಂಕ್|ബാങ്ക്/i.test(text)) {
        catEn = 'Fake Bank KYC / Account Block'; catKn = 'ನಕಲಿ ಬ್ಯಾಂಕ್ ಕೆವೈಸಿ / ಖಾತೆ ನಿರ್ಬಂಧ'; catMl = 'വ്യാജ ബാങ്ക് കെവൈസി / അക്കൗണ്ട് തടയൽ';
      } else if (/job|part-time|earn|youtube|ಕೆಲಸ|ജോലി/i.test(text)) {
        catEn = 'Part-Time Job / Task Fraud'; catKn = 'ಅರೆಕಾಲಿಕ ಉದ್ಯೋಗ ವಂಚನೆ'; catMl = 'പാർട്ട് ടൈം ജോലി തട്ടിപ്പ്';
      } else {
        catEn = 'Cyber Financial Scam'; catKn = 'ಸೈಬರ್ ಆರ್ಥಿಕ ವಂಚನೆ'; catMl = 'സൈബർ സാമ്പത്തിക തട്ടിപ്പ്';
      }
    } else if (flagsEn.length === 0) {
      flagsEn.push('Standard interpersonal or verified transactional communication pattern');
      flagsKn.push('ಸಾಮಾನ್ಯ ಅಧಿಕೃತ ವ್ಯವಹಾರಿಕ ಸಂದೇಶದ ಮಾದರಿ');
      flagsMl.push('സാധാരണ ഔദ്യോഗിക സന്ദേശ രീതി');
    }

    const translations = {
      en: {
        verdict: isScam ? 'SCAM / FRAUD DETECTED' : 'LIKELY LEGITIMATE',
        category: catEn,
        red_flags: flagsEn,
        spoken_text: isScam
          ? `Warning! This message is classified as a ${catEn} with ${confPct}% confidence. Primary red flag: ${flagsEn[0]}. Do not click unverified links or share OTP.`
          : `Verified: This message appears legitimate with a low risk score of ${confPct}%.`
      },
      kn: {
        verdict: isScam ? 'ವಂಚನೆ / ಬೆದರಿಕೆ ಪತ್ತೆಯಾಗಿದೆ' : 'ಸುರಕ್ಷಿತ ಸಂದೇಶ',
        category: catKn,
        red_flags: flagsKn,
        spoken_text: isScam
          ? `ಎಚ್ಚರಿಕೆ! ಇದು ಶೇಕಡಾ ${confPct} ರಷ್ಟು ಸಂಭವನೀಯತೆಯೊಂದಿಗೆ ಸೈಬರ್ ವಂಚನೆ ಸಂದೇಶವಾಗಿದೆ. ಪ್ರಕಾರ: ${catKn}. ದಯವಿಟ್ಟು ಯಾವುದೇ ಲಿಂಕ್ ಕ್ಲಿಕ್ ಮಾಡಬೇಡಿ ಅಥವಾ ಹಣ ಪಾವತಿಸಬೇಡಿ.`
          : `ಪರಿಶೀಲಿಸಲಾಗಿದೆ: ಈ ಸಂದೇಶವು ಸುರಕ್ಷಿತವೆಂದು ಕಂಡುಬಂದಿದೆ. ಅಪಾಯದ ಸಾಧ್ಯತೆ ಶೇಕಡಾ ${confPct}.`
      },
      ml: {
        verdict: isScam ? 'തട്ടിപ്പ് / ഭീഷണി കണ്ടെത്തി' : 'സുരക്ഷിത സന്ദേശം',
        category: catMl,
        red_flags: flagsMl,
        spoken_text: isScam
          ? `മുന്നറിയിപ്പ്! ഇത് ${confPct} ശതമാനം സാധ്യതയുള്ള ഒരു സൈബർ തട്ടിപ്പ് സന്ദേശമാണ്. വിഭാഗം: ${catMl}. യാതൊരു കാരണവശാലും ലിങ്കിൽ ക്ലിക്ക് ചെയ്യുകയോ ഒടിപി പങ്കിടുകയോ ചെയ്യരുത്.`
          : `പരിശോധിച്ചു: ഈ സന്ദേശം സുരക്ഷിതമായി കാണപ്പെടുന്നു. തട്ടിപ്പ് സാധ്യത ${confPct} ശതമാനം.`
      }
    };

    const chosen = translations[lang] || translations.en;
    const scanId = saveScanRecord({
      target_type: 'Message',
      content: text,
      detected_language: detectedLang,
      is_scam: isScam ? 1 : 0,
      verdict: translations.en.verdict,
      confidence,
      category: catEn,
      red_flags: flagsEn,
      spoken_summary: chosen.spoken_text
    });

    return {
      scan_id: scanId, text, detected_language: detectedLang, is_scam: isScam,
      verdict: chosen.verdict, severity, confidence, category: chosen.category,
      red_flags: chosen.red_flags, embedded_link: embeddedLink,
      spoken_text: chosen.spoken_text, language: lang, translations
    };
  }

  function generateComplaintLocal(payload) {
    const cid = incrementComplaintCount();
    const lang = (payload.lang || 'en').toLowerCase();
    const draft = `====================================================================
     FORMAL CYBERCRIME COMPLAINT DRAFT (NCRP / HELPLINE 1930)
====================================================================
Complaint Reference ID : DRAFT-${cid}
Date Generated         : ${new Date().toLocaleString()}
Reported Category      : ${payload.incident_type}

1. COMPLAINANT DETAILS:
   Name                : ${payload.complainant_name}
   Contact Phone       : ${payload.complainant_phone}
   Victim Bank/Wallet  : ${payload.victim_bank_wallet}

2. TRANSACTION & LOSS PARTICULARS:
   UTR / Transaction ID: ${payload.transaction_id_utr}
   Total Amount Lost   : INR ${Number(payload.amount_lost).toFixed(2)}

3. SUSPECT IDENTIFIERS:
   Suspect Details     : ${payload.suspect_details}

4. INCIDENT NARRATIVE:
   ${payload.incident_narrative}

5. APPLICABLE LEGAL PROVISIONS:
   - Section 66C & Section 66D of the Information Technology Act, 2000
   - Section 420 of the Indian Penal Code (Cheating)

6. PRAYER / REQUEST FOR ACTION:
   Requesting immediate lien / freeze on beneficiary bank accounts via
   Citizen Financial Cyber Fraud Reporting System (Helpline 1930) and
   registration of formal investigation on https://cybercrime.gov.in.
====================================================================`;

    const summaries = {
      en: `Complaint draft #${cid} generated for INR ${payload.amount_lost}. Call Helpline 1930 immediately with UTR ${payload.transaction_id_utr} and submit this draft on cybercrime.gov.in.`,
      kn: `ದೂರು ದಾಖಲೆ ಯಶಸ್ವಿಯಾಗಿ ಸಿದ್ಧಗೊಂಡಿದೆ. ಒಟ್ಟು ವಂಚನೆಯಾದ ಮೊತ್ತ ${payload.amount_lost} ರೂ. ದಯವಿಟ್ಟು ತಕ್ಷಣ 1930 ಸಹಾಯವಾಣಿಗೆ ಕರೆ ಮಾಡಿ UTR ಸಂಖ್ಯೆ ${payload.transaction_id_utr} ನೀಡಿ.`,
      ml: `പരാതി ഡ്രാഫ്റ്റ് തയ്യാറായി. നഷ്ടപ്പെട്ട തുക ${payload.amount_lost} രൂപ. ഉടൻ തന്നെ 1930 ഹെൽപ്പ് ലൈനിൽ വിളിച്ച് UTR നമ്പർ ${payload.transaction_id_utr} നൽകുക.`
    };

    const list = getStoredComplaints();
    list.unshift({
      complaint_id: cid,
      timestamp: new Date().toLocaleString(),
      incident_type: payload.incident_type,
      complainant_name: payload.complainant_name,
      complainant_phone: payload.complainant_phone,
      victim_bank_wallet: payload.victim_bank_wallet,
      transaction_id_utr: payload.transaction_id_utr,
      amount_lost: Number(payload.amount_lost) || 0,
      suspect_details: payload.suspect_details,
      incident_narrative: payload.incident_narrative,
      status: 'DRAFT_GENERATED'
    });
    saveComplaints(list);

    return {
      complaint_id: cid,
      formal_complaint_text: draft,
      spoken_summary: summaries[lang] || summaries.en
    };
  }

  function handleChatLocal(query, lang) {
    lang = (lang || 'en').toLowerCase();
    const q = (query || '').trim();
    const ql = q.toLowerCase();
    const t = (en, kn, ml) => (lang === 'kn' ? kn : lang === 'ml' ? ml : en);

    const urlMatch = q.match(/https?:\/\/[^\s]+|upi:\/\/[^\s]+/i);
    if (urlMatch && !q.endsWith('?') && q.split(/\s+/).length <= 4) {
      const linkRes = inspectUrlLocal(urlMatch[0], lang);
      return { spoken_text: linkRes.spoken_text, language: lang, avatar_state: linkRes.severity === 'CRITICAL' ? 'critical' : 'normal' };
    }
    if (/how many|count|stats|ಎಷ್ಟು|എത്ര/i.test(ql)) {
      const scans = getStoredScans();
      const scams = scans.filter(s => s.is_scam).length;
      return {
        spoken_text: t(
          `The assistant has logged ${scans.length} scans locally, with ${scams} flagged threats.`,
          `ಇಲ್ಲಿಯವರೆಗೆ ${scans.length} ಸಂದೇಶಗಳನ್ನು ಪರಿಶೀಲಿಸಲಾಗಿದ್ದು ${scams} ವಂಚನೆಗಳು ಪತ್ತೆಯಾಗಿವೆ.`,
          `ഇതുവരെ ${scans.length} പരിശോധനകളിൽ ${scams} തട്ടിപ്പുകൾ കണ്ടെത്തിയിട്ടുണ്ട്.`
        ),
        language: lang,
        avatar_state: 'normal'
      };
    }
    if (/electricity|bescom|kseb|bill|ವಿದ್ಯುತ್|വൈദ്യുതി/i.test(ql)) {
      return {
        spoken_text: t(
          'Electricity bill scam messages create false panic claiming power will be cut tonight at 9:30 PM, pushing victims to call fake mobile numbers or install AnyDesk APK apps. Always verify bills via official helpline 1912.',
          'ವಿದ್ಯುತ್ ಬಿಲ್ ವಂಚನೆ ಸಂದೇಶಗಳು ರಾತ್ರಿ ಕರೆಂಟ್ ಕಟ್ ಆಗುತ್ತದೆ ಎಂದು ಭಯ ಹುಟ್ಟಿಸಿ ನಿಮ್ಮ ಒಟಿಪಿ ಮತ್ತು ಹಣ ಕದಿಯಲು ಪ್ರಯತ್ನಿಸುತ್ತವೆ. ಅಧಿಕೃತ 1912 ಸಹಾಯವಾಣಿಯಲ್ಲಿ ಪರಿಶೀಲಿಸಿ.',
          'വൈദ്യുതി ബിൽ തട്ടിപ്പ് സന്ദേശങ്ങൾ രാത്രി വൈദ്യുതി വിച്ഛേദിക്കുമെന്ന് ഭീഷണിപ്പെടുത്തി ഒടിപിയും പണവും തട്ടിയെടുക്കാൻ ശ്രമിക്കുന്നു. എപ്പോഴും 1912-ൽ ഉറപ്പുവരുത്തുക.'
        ),
        language: lang,
        avatar_state: 'analyzing'
      };
    }
    if (/1930|lost money|scammed|complaint|ಹಣ ಕಡಿತ|പണം നഷ്ടപ്പെട്ടു/i.test(ql)) {
      return {
        spoken_text: t(
          'Call National Cyber Helpline 1930 immediately within the 2 to 4 hour Golden Hour window with your UTR number so banks can freeze the money in transit, then file a complaint on cybercrime.gov.in.',
          'ಹಣ ಕಳೆದುಕೊಂಡಿದ್ದರೆ ತಕ್ಷಣವೇ 2 ರಿಂದ 4 ಗಂಟೆಗಳ ಗೋಲ್ಡನ್ ಅವರ್ ಒಳಗೆ 1930 ಸಹಾಯವಾಣಿಗೆ UTR ಸಂಖ್ಯೆಯೊಂದಿಗೆ ಕರೆ ಮಾಡಿ ಮತ್ತು cybercrime.gov.in ನಲ್ಲಿ ದೂರು ದಾಖಲಿಸಿ.',
          'പണം നഷ്ടപ്പെട്ടാൽ ഉടൻ തന്നെ 1930 ഹെൽപ്പ് ലൈനിൽ UTR നമ്പറുമായി വിളിക്കുകയും cybercrime.gov.in വഴി പരാതി നൽകുകയും ചെയ്യുക.'
        ),
        language: lang,
        avatar_state: 'analyzing'
      };
    }
    if (/upi|qr|pin|refund|phishing|link|kyc/i.test(ql)) {
      return {
        spoken_text: t(
          'Never enter your UPI PIN to receive refunds, and never open unverified bank KYC links with raw IP addresses or .top/.online domains. Paste any suspicious link into the Scan tab to check opening risks.',
          'ರಿಫಂಡ್ ಪಡೆಯಲು ಎಂದಿಗೂ ಯುಪಿಐ ಪಿನ್ ಹಾಕಬೇಡಿ ಮತ್ತು ಅನುಮಾನಾಸ್ಪದ ಬ್ಯಾಂಕ್ ಕೆವೈಸಿ ಲಿಂಕ್ ತೆರೆಯಬೇಡಿ. ಯಾವುದೇ ಲಿಂಕ್ ಅನ್ನು Scan ವಿಭಾಗದಲ್ಲಿ ಪರಿಶೀಲಿಸಿ.',
          'റീഫണ്ട് ലഭിക്കാൻ ഒരിക്കലും യുപിഐ പിൻ നൽകരുത്, സംശയാസ്പദമായ കെവൈസി ലിങ്കുകൾ തുറക്കരുത്. ലിങ്കുകൾ Scan ടാബിൽ പരിശോധിക്കുക.'
        ),
        language: lang,
        avatar_state: 'normal'
      };
    }
    return {
      spoken_text: t(
        'I am your AI Cybersecurity Assistant. Ask me about phishing links, electricity bill scams, UPI/QR fraud, or Helpline 1930 steps — or paste a suspicious link in the Scan tab.',
        'ನಾನು ನಿಮ್ಮ AI ಸೈಬರ್ ಭದ್ರತಾ ಸಹಾಯಕ. ನೀವು ಫಿಶಿಂಗ್ ಲಿಂಕ್, ವಿದ್ಯುತ್ ಬಿಲ್ ವಂಚನೆ, ಯುಪಿಐ ವಂಚನೆ ಅಥವಾ 1930 ಸಹಾಯವಾಣಿ ಬಗ್ಗೆ ಕೇಳಬಹುದು.',
        'ഞാൻ നിങ്ങളുടെ AI സൈബർ സുരക്ഷാ സഹായിയാണ്. ഫിഷിംഗ് ലിങ്കുകൾ, വൈദ്യുതി ബിൽ തട്ടിപ്പ്, യുപിഐ തട്ടിപ്പ്, അല്ലെങ്കിൽ 1930 ഹെൽപ്പ് ലൈൻ എന്നിവയെക്കുറിച്ച് ചോദിക്കാം.'
      ),
      language: lang,
      avatar_state: 'normal'
    };
  }

  function jsonResponse(obj, status = 200) {
    return new Response(JSON.stringify(obj), {
      status,
      headers: { 'Content-Type': 'application/json' }
    });
  }

  function resolveSessionUser(init) {
    const headers = (init && init.headers) || {};
    const auth = headers['Authorization'] || headers['authorization'] || '';
    if (!auth.toLowerCase().startsWith('bearer ')) return null;
    const token = auth.split(' ')[1];
    const sessions = getStoredSessions();
    const uid = sessions[token];
    if (!uid) return null;
    const user = getStoredUsers().find(u => u.id === uid && u.is_active);
    if (!user) return null;
    return { id: user.id, username: user.username, full_name: user.full_name, role: user.role, token };
  }

  const nativeFetch = window.fetch.bind(window);
  window.fetch = async function (input, init) {
    const url = typeof input === 'string' ? input : (input && input.url) || '';
    if (!url.startsWith('/api/')) {
      return nativeFetch(input, init);
    }

    const bodyText = init && typeof init.body === 'string' ? init.body : null;
    let payload = {};
    if (bodyText) {
      try { payload = JSON.parse(bodyText); } catch (e) {}
    }

    // Auth & RBAC Endpoints (Static Mode)
    if (url.startsWith('/api/auth/login')) {
      const user = getStoredUsers().find(
        u => u.username.toLowerCase() === (payload.username || '').trim().toLowerCase() && u.password === payload.password
      );
      if (!user) {
        appendLoginLog({ username: payload.username || 'unknown', full_name: 'Unregistered Attempt', role: 'unknown', event_type: 'LOGIN_FAILED', details: 'Invalid credentials' });
        return jsonResponse({ detail: 'Invalid username or password.' }, 401);
      }
      if (!user.is_active) {
        appendLoginLog({ username: user.username, full_name: user.full_name, role: user.role, event_type: 'LOGIN_FAILED', details: 'Account disabled' });
        return jsonResponse({ detail: 'Account disabled by Administrator.' }, 403);
      }
      const token = 'static_' + Math.random().toString(36).slice(2) + Date.now();
      const sessions = getStoredSessions();
      sessions[token] = user.id;
      saveSessions(sessions);
      appendLoginLog({ username: user.username, full_name: user.full_name, role: user.role, event_type: 'LOGIN_SUCCESS', details: `Signed in as ${user.role.toUpperCase()}` });
      return jsonResponse({ token, user: { id: user.id, username: user.username, full_name: user.full_name, role: user.role } });
    }
    if (url.startsWith('/api/auth/register')) {
      const users = getStoredUsers();
      const uname = (payload.username || '').trim();
      if (uname.length < 3 || (payload.password || '').length < 6) {
        return jsonResponse({ detail: 'Username min 3 chars and password min 6 chars.' }, 400);
      }
      if (users.some(u => u.username.toLowerCase() === uname.toLowerCase())) {
        return jsonResponse({ detail: `Username '${uname}' already exists.` }, 400);
      }
      const nextId = Math.max(...users.map(u => u.id)) + 1;
      const newUser = { id: nextId, username: uname, password: payload.password, full_name: payload.full_name || uname, role: 'citizen', is_active: 1 };
      users.push(newUser);
      saveUsers(users);
      const token = 'static_' + Math.random().toString(36).slice(2) + Date.now();
      const sessions = getStoredSessions();
      sessions[token] = newUser.id;
      saveSessions(sessions);
      appendLoginLog({ username: newUser.username, full_name: newUser.full_name, role: 'citizen', event_type: 'REGISTER', details: 'Self-registered CITIZEN account' });
      return jsonResponse({ token, user: { id: newUser.id, username: newUser.username, full_name: newUser.full_name, role: 'citizen' } });
    }
    if (url.startsWith('/api/auth/me')) {
      const u = resolveSessionUser(init);
      if (!u) return jsonResponse({ detail: 'Unauthorized' }, 401);
      return jsonResponse({ user: { id: u.id, username: u.username, full_name: u.full_name, role: u.role } });
    }
    if (url.startsWith('/api/auth/logout')) {
      const u = resolveSessionUser(init);
      if (u) {
        const sessions = getStoredSessions();
        delete sessions[u.token];
        saveSessions(sessions);
        appendLoginLog({ username: u.username, full_name: u.full_name, role: u.role, event_type: 'LOGOUT', details: 'User signed out' });
      }
      return jsonResponse({ status: 'logged_out' });
    }

    // Require login for protected static API routes
    const activeUser = resolveSessionUser(init);
    if (!url.startsWith('/api/tts') && !activeUser) {
      return jsonResponse({ detail: 'Authentication required.' }, 401);
    }

    if (url.startsWith('/api/admin/login-logs')) {
      if (activeUser.role !== 'admin') return jsonResponse({ detail: 'Admin access required.' }, 403);
      const params = new URLSearchParams(url.split('?')[1] || '');
      const roleFilter = params.get('role');
      const allLogs = getStoredLoginLogs();
      const logs = roleFilter && ['citizen', 'officer', 'admin'].includes(roleFilter)
        ? allLogs.filter(l => l.role === roleFilter)
        : allLogs;
      const sessionsObj = getStoredSessions();
      const users = getStoredUsers();
      const activeSessions = Object.entries(sessionsObj).map(([tok, uid], i) => {
        const usr = users.find(x => x.id === uid) || {};
        return { session_id: i + 1, token_key: tok, user_id: uid, username: usr.username || 'user', full_name: usr.full_name || '', role: usr.role || 'citizen', created_at: 'Active', ip_address: '127.0.0.1' };
      });
      return jsonResponse({
        logs,
        summary: {
          total_logins: allLogs.filter(l => l.event_type === 'LOGIN_SUCCESS').length,
          officer_logins: allLogs.filter(l => l.event_type === 'LOGIN_SUCCESS' && l.role === 'officer').length,
          citizen_logins: allLogs.filter(l => l.event_type === 'LOGIN_SUCCESS' && l.role === 'citizen').length,
          admin_logins: allLogs.filter(l => l.event_type === 'LOGIN_SUCCESS' && l.role === 'admin').length,
          failed_logins: allLogs.filter(l => l.event_type === 'LOGIN_FAILED').length,
          active_sessions: activeSessions.length
        },
        active_sessions: activeSessions
      });
    }
    if (/^\/api\/admin\/sessions\/\d+/.test(url)) {
      if (activeUser.role !== 'admin') return jsonResponse({ detail: 'Admin access required.' }, 403);
      const sid = parseInt(url.split('/').pop(), 10);
      const sessionsObj = getStoredSessions();
      const keys = Object.keys(sessionsObj);
      if (keys[sid - 1]) {
        delete sessionsObj[keys[sid - 1]];
        saveSessions(sessionsObj);
      }
      return jsonResponse({ status: 'revoked', session_id: sid });
    }

    if (url.startsWith('/api/admin/users')) {
      if (activeUser.role !== 'admin') return jsonResponse({ detail: 'Admin access required.' }, 403);
      const users = getStoredUsers();
      const method = (init && init.method || 'GET').toUpperCase();
      if (method === 'GET') {
        return jsonResponse({ users: users.map(({ password, ...rest }) => rest) });
      }
      if (method === 'POST') {
        const uname = (payload.username || '').trim();
        if (uname.length < 3 || (payload.password || '').length < 6) {
          return jsonResponse({ detail: 'Username min 3 chars and password min 6 chars.' }, 400);
        }
        if (users.some(u => u.username.toLowerCase() === uname.toLowerCase())) {
          return jsonResponse({ detail: `Username '${uname}' already exists.` }, 400);
        }
        const nextId = Math.max(...users.map(u => u.id)) + 1;
        const created = { id: nextId, username: uname, password: payload.password, full_name: payload.full_name || uname, role: payload.role || 'citizen', is_active: 1 };
        users.push(created);
        saveUsers(users);
        const { password, ...safeUser } = created;
        return jsonResponse({ user: safeUser });
      }
      if (method === 'PATCH') {
        const uid = parseInt(url.split('/').pop(), 10);
        const idx = users.findIndex(u => u.id === uid);
        if (idx === -1) return jsonResponse({ detail: 'User not found.' }, 404);
        if (payload.is_active !== undefined) users[idx].is_active = payload.is_active ? 1 : 0;
        if (payload.role !== undefined) users[idx].role = payload.role;
        saveUsers(users);
        return jsonResponse({ status: 'updated' });
      }
    }

    if (url.startsWith('/api/complaints/history')) {
      if (activeUser.role !== 'officer' && activeUser.role !== 'admin') {
        return jsonResponse({ detail: 'Officer or Admin access required.' }, 403);
      }
      return jsonResponse({ complaints: getStoredComplaints() });
    }
    if (/^\/api\/complaints\/\d+\/status/.test(url)) {
      if (activeUser.role !== 'officer' && activeUser.role !== 'admin') {
        return jsonResponse({ detail: 'Officer or Admin access required.' }, 403);
      }
      const cid = parseInt(url.split('/')[3], 10);
      const list = getStoredComplaints();
      const idx = list.findIndex(c => c.complaint_id === cid);
      if (idx === -1) return jsonResponse({ detail: 'Complaint not found.' }, 404);
      list[idx].status = payload.status;
      saveComplaints(list);
      return jsonResponse({ status: 'updated', complaint_id: cid, new_status: payload.status });
    }
    if (/^\/api\/complaints\/\d+\/contacts/.test(url)) {
      if (activeUser.role !== 'officer' && activeUser.role !== 'admin') {
        return jsonResponse({ detail: 'Officer or Admin access required.' }, 403);
      }
      const cid = parseInt(url.split('/')[3], 10);
      return jsonResponse({ contacts: getStoredContacts().filter(c => c.complaint_id === cid) });
    }
    if (/^\/api\/complaints\/\d+\/contact/.test(url)) {
      if (activeUser.role !== 'officer' && activeUser.role !== 'admin') {
        return jsonResponse({ detail: 'Officer or Admin access required.' }, 403);
      }
      const cid = parseInt(url.split('/')[3], 10);
      appendVictimContact({
        complaint_id: cid,
        officer_username: activeUser.username,
        officer_name: activeUser.full_name,
        channel: payload.channel || 'Phone Call',
        message_to_victim: payload.message_to_victim || ''
      });
      return jsonResponse({
        status: 'contact_logged',
        complaint_id: cid,
        contacts: getStoredContacts().filter(c => c.complaint_id === cid)
      });
    }

    if (url.startsWith('/api/detect/link')) {
      return jsonResponse(inspectUrlLocal(payload.url || '', payload.lang || 'en'));
    }
    if (url.startsWith('/api/detect/message')) {
      return jsonResponse(analyzeMessageLocal(payload.message_text || '', payload.lang));
    }
    if (url.startsWith('/api/detect/qr')) {
      const langParam = new URLSearchParams(url.split('?')[1] || '').get('lang') || 'en';
      if ('BarcodeDetector' in window && init && init.body instanceof FormData) {
        try {
          const file = init.body.get('file');
          const bmp = await createImageBitmap(file);
          const detector = new window.BarcodeDetector({ formats: ['qr_code'] });
          const codes = await detector.detect(bmp);
          if (codes && codes.length > 0 && codes[0].rawValue) {
            const res = inspectUrlLocal(codes[0].rawValue, langParam);
            res.decoded_from_qr = true;
            return jsonResponse(res);
          }
        } catch (err) {}
      }
      return jsonResponse({
        detail: 'QR image decoding uses Python OpenCV on the FastAPI backend (`python run.py`), or paste the decoded link into the Paste Link tab.'
      }, 400);
    }
    if (url.startsWith('/api/incident/complaint/generate')) {
      return jsonResponse(generateComplaintLocal(payload));
    }
    if (url.startsWith('/api/assistant/chat')) {
      return jsonResponse(handleChatLocal(payload.query_text || '', payload.target_lang || 'en'));
    }
    if (url.startsWith('/api/scans/history')) {
      return jsonResponse({ scans: getStoredScans().slice(0, 10) });
    }
    if (url.startsWith('/api/metrics')) {
      const scans = getStoredScans();
      return jsonResponse({
        live_metrics: {
          total_scanned: scans.length,
          scams_flagged: scans.filter(s => s.is_scam).length,
          complaints_generated: getComplaintCount(),
          total_reported_fraud_inr: 0
        },
        model_performance: (activeUser.role === 'officer' || activeUser.role === 'admin') ? {
          model_name: 'TF-IDF + Multinomial Naive Bayes',
          accuracy: 1.0,
          precision: 1.0,
          recall: 1.0,
          f1_score: 1.0
        } : {}
      });
    }
    if (url.startsWith('/api/tts')) {
      return new Response(null, { status: 503 });
    }

    return nativeFetch(input, init);
  };
})();
