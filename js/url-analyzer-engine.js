/**
 * CYBERGUARD - Simple Local Website Link Checker Engine
 * Performs basic local checks on a pasted web address without ever opening or fetching it.
 */
(function (global) {
  'use strict';

  const EXAMPLE_URLS = [
    {
      label: 'Normal Website',
      url: 'https://www.example.com/help/contact'
    },
    {
      label: 'Insecure HTTP Link',
      url: 'http://shop.example.com/checkout'
    },
    {
      label: 'Lookalike Website',
      url: 'https://examp1e-support.example.org/billing/update'
    },
    {
      label: 'Suspicious Redirect',
      url: 'https://tracker.example.org/out?redirect=http://198.51.100.44/login'
    },
    {
      label: 'Invalid Link',
      url: 'ht!tp://not a valid website'
    }
  ];

  const URL_SHORTENERS = [
    'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'rb.gy', 'is.gd', 'buff.ly', 'cutt.ly'
  ];

  const SENSITIVE_KEYWORDS = [
    'login', 'verify', 'secure', 'update', 'billing', 'password', 'confirm', 'suspend', 'account', 'signin'
  ];

  const REDIRECT_PARAM_NAMES = [
    'redirect', 'url', 'next', 'dest', 'destination', 'target', 'return', 'returnurl', 'goto', 'continue'
  ];

  const LOOKALIKE_PATTERNS = [
    /examp1e|exarnple|exampel/i,
    /paypa1|paypai|peypal/i,
    /micr0soft|micros0ft|rnicrosoft/i,
    /g00gle|goog1e/i,
    /amaz0n|arnazon/i,
    /app1e/i,
    /netf1ix/i,
    /secur1ty|acc0unt|l0gin/i
  ];

  /**
   * Analyzes a URL locally and returns plain-English findings (max 5 reasons).
   */
  function analyzeUrl(rawInput) {
    const trimmed = String(rawInput || '').trim();
    if (!trimmed) {
      return {
        isEmpty: true,
        isValid: false,
        rawUrl: '',
        error: 'Please enter or paste a website link first.'
      };
    }

    if (/\s/.test(trimmed)) {
      return {
        isEmpty: false,
        isValid: false,
        rawUrl: trimmed,
        error: 'That does not look like a valid website link because it contains spaces. Check for typos and try again.'
      };
    }

    let parsed;
    try {
      parsed = new URL(trimmed);
    } catch (err) {
      return {
        isEmpty: false,
        isValid: false,
        rawUrl: trimmed,
        error: 'That link format could not be understood. Make sure it starts with https:// or http:// (for example: https://www.example.com).'
      };
    }

    if (!parsed.hostname && parsed.protocol !== 'javascript:' && parsed.protocol !== 'data:') {
      return {
        isEmpty: false,
        isValid: false,
        rawUrl: trimmed,
        error: 'The link is missing a website name. Please paste the full web address.'
      };
    }

    const protocol = parsed.protocol.toLowerCase();
    const hostname = (parsed.hostname || '').toLowerCase();
    const pathname = parsed.pathname || '/';
    const searchParams = parsed.searchParams;
    const labels = hostname ? hostname.split('.').filter(Boolean) : [];
    const rootDomain = labels.length >= 2 ? labels.slice(-2).join('.') : hostname || '(none)';

    const reasons = [];
    let riskScore = 0;

    function addReason(text, weight) {
      if (reasons.indexOf(text) === -1) {
        reasons.push(text);
        riskScore += weight;
      }
    }

    // 1. Insecure HTTP or dangerous script scheme
    if (protocol === 'javascript:' || protocol === 'data:') {
      addReason('The link uses a special browser script format instead of a normal webpage address.', 65);
    } else if (protocol === 'http:') {
      addReason('The website uses an insecure HTTP connection (information sent to it is not encrypted).', 20);
    } else if (protocol !== 'https:') {
      addReason('The link uses an unusual connection type instead of standard HTTPS.', 20);
    }

    // 2. IP-based hostname
    const isIpv4 = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(hostname);
    const isIpv6 = hostname.indexOf(':') !== -1 || /^\[.*\]$/.test(hostname);
    if (isIpv4 || isIpv6) {
      addReason('The link uses a raw numeric IP address instead of a normal website name.', 32);
    }

    // 3. Unusual / Punycode characters
    if (hostname.indexOf('xn--') !== -1) {
      addReason('The domain contains unusual encoded characters (often used to mimic real websites).', 35);
    }

    // 4. Misspelled / lookalike website names
    const looksLikeImpersonation = LOOKALIKE_PATTERNS.some(function (rx) {
      return rx.test(hostname);
    });
    if (looksLikeImpersonation) {
      addReason('The domain resembles another well-known website name using swapped letters or numbers.', 35);
    }

    // 5. Suspicious subdomains
    const embeddedDomainTrick = /\.(com|org|net|edu|gov)\./i.test(hostname) && labels.length >= 4;
    if (!isIpv4 && (embeddedDomainTrick || labels.length >= 4)) {
      addReason('The web address uses a long chain of extra subdomains that can hide the real website owner.', embeddedDomainTrick ? 32 : 18);
    }

    // 6. URL shorteners
    if (URL_SHORTENERS.indexOf(hostname) !== -1 || URL_SHORTENERS.indexOf(rootDomain) !== -1) {
      addReason('This is a shortened link, which hides where the page actually goes until you visit it.', 22);
    }

    // 7. Redirect parameters
    let hasRedirect = false;
    let redirectToRisky = false;
    searchParams.forEach(function (val, key) {
      if (REDIRECT_PARAM_NAMES.indexOf(key.toLowerCase()) !== -1) {
        hasRedirect = true;
        if (/https?:\/\/\d{1,3}\.|http:\/\//i.test(val)) {
          redirectToRisky = true;
        }
      }
    });
    if (hasRedirect) {
      addReason(
        'The link contains a suspicious redirect parameter that may forward you to a different website.',
        redirectToRisky ? 35 : 22
      );
    }

    // 8. Unusual port
    if (parsed.port && parsed.port !== '80' && parsed.port !== '443') {
      addReason('The link points to an unusual network port number (:' + parsed.port + ').', 20);
    }

    // 9. Misleading @ symbol or double file extension
    const hasAuthorityAt = Boolean(parsed.username || parsed.password || (trimmed.indexOf('@') !== -1 && trimmed.indexOf('@') < trimmed.indexOf('/', 8)));
    const hasDoubleExt = /\.[a-z0-9]{2,4}\.(?:html|exe|scr|js|zip|bat)$/i.test(pathname);
    if (hasAuthorityAt || hasDoubleExt) {
      addReason('The link structure appears misleading and may disguise its real destination.', 35);
    }

    // 10. Sensitive account words combined with other warning signs
    const inspectText = (hostname + ' ' + pathname + ' ' + parsed.search).toLowerCase();
    const hasSensitiveWords = SENSITIVE_KEYWORDS.some(function (kw) {
      return inspectText.indexOf(kw) !== -1;
    });
    if (hasSensitiveWords && reasons.length > 0) {
      addReason('The link mentions login, billing, or account verification alongside other warning signs.', 15);
    }

    riskScore = Math.max(0, Math.min(100, riskScore));

    // Never classify as Red based on a single weak indicator (unless script scheme)
    let color = 'green';
    let headline = 'No obvious warning signs found.';
    let guidance = 'Basic local checks did not spot common red flags. Still make sure you recognize and trust the sender before entering personal information.';

    if ((reasons.length >= 2 && riskScore >= 45) || protocol === 'javascript:' || protocol === 'data:') {
      color = 'red';
      headline = 'Several suspicious signs detected.';
      guidance = 'Do not sign in, pay, or share personal details through this link. Visit the official website by typing its address yourself or using a saved bookmark.';
    } else if (reasons.length >= 1) {
      color = 'yellow';
      headline = 'Some things need attention.';
      guidance = 'One or more details look unusual. Double-check who sent this link and confirm the website address carefully before proceeding.';
    }

    return {
      isEmpty: false,
      isValid: true,
      rawUrl: trimmed,
      protocol: protocol.replace(':', '').toUpperCase(),
      hostname: hostname || '(none)',
      rootDomain: rootDomain,
      color: color,
      headline: headline,
      guidance: guidance,
      reasons: reasons.slice(0, 5),
      riskScore: riskScore
    };
  }

  global.CyberGuardUrlEngine = {
    EXAMPLE_URLS: EXAMPLE_URLS,
    analyzeUrl: analyzeUrl
  };
})(window);
