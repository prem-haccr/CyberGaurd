/**
 * CYBERGUARD - Simple Local Email Safety Checker Engine
 * Parses pasted text or .eml/.txt files strictly inside the browser.
 * Never uploads email content, never executes HTML/scripts, never opens links.
 */
(function (global) {
  'use strict';

  const MAX_FILE_BYTES = 2 * 1024 * 1024; // 2 MB
  const ALLOWED_EXTENSIONS = ['.eml', '.txt'];

  const SAMPLE_SUSPICIOUS_EMAIL =
    'From: Account Support <support@mail-verify.example.net>\n' +
    'Reply-To: urgent-desk@external-relay.example.org\n' +
    'Subject: URGENT: Your account will be suspended in 2 hours\n\n' +
    'Dear Customer,\n\n' +
    'Your account has been flagged for unusual activity. You must verify your password and banking details immediately within 2 hours or your account will be locked.\n\n' +
    'Verify here: http://login-check.example.net/account-confirm\n' +
    'Attached document: Account_Notice.pdf.html\n';

  function validateEmailFile(file) {
    if (!file) {
      return { valid: false, error: 'No file selected.' };
    }
    const lower = String(file.name || '').toLowerCase();
    const hasAllowedExt = ALLOWED_EXTENSIONS.some(function (ext) { return lower.endsWith(ext); });
    if (!hasAllowedExt) {
      return { valid: false, error: 'Please choose a .eml or .txt email file.' };
    }
    if (file.size === 0) {
      return { valid: false, error: 'The selected file is empty.' };
    }
    if (file.size > MAX_FILE_BYTES) {
      return { valid: false, error: 'File is larger than the 2 MB limit.' };
    }
    return { valid: true, error: '' };
  }

  function formatBytes(bytes) {
    if (bytes < 1024) return bytes + ' B';
    if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + ' KB';
    return (bytes / (1024 * 1024)).toFixed(2) + ' MB';
  }

  function parseRawEmail(rawText) {
    const normalized = String(rawText || '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
    const splitIndex = normalized.indexOf('\n\n');

    let rawHeaderBlock = '';
    let rawBodyBlock = normalized;

    if (splitIndex !== -1 && /^[A-Za-z0-9-]+:\s*/m.test(normalized.slice(0, splitIndex))) {
      rawHeaderBlock = normalized.slice(0, splitIndex);
      rawBodyBlock = normalized.slice(splitIndex + 2);
    } else if (/^(?:From|To|Subject|Date|Reply-To|Return-Path):/im.test(normalized)) {
      rawHeaderBlock = normalized;
      rawBodyBlock = '';
    }

    const unfolded = [];
    rawHeaderBlock.split('\n').forEach(function (line) {
      if (/^[ \t]+/.test(line) && unfolded.length > 0) {
        unfolded[unfolded.length - 1] += ' ' + line.trim();
      } else if (line.trim()) {
        unfolded.push(line);
      }
    });

    const headers = {
      from: null,
      replyTo: null,
      returnPath: null,
      subject: null,
      contentDisposition: null
    };

    unfolded.forEach(function (line) {
      const colonIdx = line.indexOf(':');
      if (colonIdx === -1) return;
      const key = line.slice(0, colonIdx).trim().toLowerCase();
      const val = line.slice(colonIdx + 1).trim();
      if (!val) return;
      if (key === 'from' && !headers.from) headers.from = val;
      else if (key === 'reply-to' && !headers.replyTo) headers.replyTo = val;
      else if (key === 'return-path' && !headers.returnPath) headers.returnPath = val;
      else if (key === 'subject' && !headers.subject) headers.subject = val;
      else if (key === 'content-disposition') {
        headers.contentDisposition = (headers.contentDisposition ? headers.contentDisposition + '; ' : '') + val;
      }
    });

    const body = sanitizeBody(rawBodyBlock);
    const urls = extractUrls(rawBodyBlock + '\n' + body);

    return { headers: headers, body: body, urls: urls };
  }

  function sanitizeBody(rawBody) {
    let text = String(rawBody || '');
    text = text.replace(/<script[\s\S]*?<\/script>/gi, ' ');
    text = text.replace(/<style[\s\S]*?<\/style>/gi, ' ');
    text = text.replace(/<\/?(?:p|div|br|tr|li|h[1-6])[^>]*>/gi, '\n');
    text = text.replace(/<[^>]+>/g, ' ');
    text = text
      .replace(/&nbsp;/gi, ' ')
      .replace(/&amp;/gi, '&')
      .replace(/&lt;/gi, '<')
      .replace(/&gt;/gi, '>')
      .replace(/&quot;/gi, '"')
      .replace(/&#39;/gi, "'");
    return text.replace(/[ \t]+/g, ' ').trim().slice(0, 12000);
  }

  function extractUrls(text) {
    const matches = String(text || '').match(/https?:\/\/[^\s<>'")\]]+/gi) || [];
    return Array.from(new Set(matches.map(function (u) {
      return u.replace(/[.,;:!?]+$/, '');
    }))).slice(0, 20);
  }

  function extractDomain(headerVal) {
    const match = String(headerVal || '').match(/[a-zA-Z0-9._%+-]+@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})/);
    return match ? match[1].toLowerCase() : '';
  }

  function extractUrlHost(url) {
    const match = String(url || '').match(/^https?:\/\/([^/:?#]+)/i);
    return match ? match[1].toLowerCase() : '';
  }

  /**
   * Analyzes a parsed email and returns ordinary-language results:
   * Looks Less Suspicious (green), Needs Attention (yellow), or Highly Suspicious (red).
   */
  function analyzeParsedEmail(parsed) {
    const h = parsed.headers;
    const combined = ((h.subject || '') + '\n' + (parsed.body || '')).toLowerCase();
    const fromDomain = extractDomain(h.from);
    const replyDomain = extractDomain(h.replyTo);
    const returnDomain = extractDomain(h.returnPath);

    const reasons = [];
    let score = 0;

    function addReason(text, weight) {
      if (reasons.indexOf(text) === -1) {
        reasons.push(text);
        score += weight;
      }
    }

    // 1. Sender address looks unusual or mismatched Reply-To
    if (fromDomain && (fromDomain.indexOf('xn--') !== -1 || /(?:-verify|-secure|-login|-support|-billing|-update)\./i.test(fromDomain) || /^\d{1,3}(?:\.\d{1,3}){3}$/.test(fromDomain))) {
      addReason('Sender address looks unusual.', 25);
    } else if (h.from) {
      const displayPart = h.from.split('<')[0].toLowerCase();
      const claimsOfficial = /(support|security|bank|payroll|billing|helpdesk|admin)/.test(displayPart);
      if (claimsOfficial && ['gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com'].indexOf(fromDomain) !== -1) {
        addReason('Sender address looks unusual for an official organization message.', 25);
      }
    }

    if ((fromDomain && replyDomain && fromDomain !== replyDomain) || (fromDomain && returnDomain && fromDomain !== returnDomain)) {
      addReason('Reply address and sender address do not match.', 25);
    }

    // 2. Urgent action
    if (/(urgent|immediately|within \d+ hours|suspended|suspend|locked|final notice|before midnight|act now|expires today)/.test(combined)) {
      addReason('Message asks for urgent action or threatens account lockout.', 20);
    }

    // 3. Requests personal or financial information
    if (/(password|pin|otp|verification code|authenticator|bank|wire transfer|routing|credit card|ssn|tax id|login credentials|verify your account)/.test(combined)) {
      addReason('Message requests personal, login, or financial information.', 25);
    }

    // 4. Link inconsistencies or risky URLs
    const hasRiskyUrl = parsed.urls.some(function (u) {
      const host = extractUrlHost(u);
      return u.toLowerCase().indexOf('http://') === 0 ||
        /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) ||
        (fromDomain && host && host !== fromDomain && !host.endsWith('.' + fromDomain));
    });
    if (hasRiskyUrl) {
      addReason('Links in the message point to an unencrypted page or a different website than the sender.', 22);
    }

    // 5. Unexpected attachment references
    const attText = (h.contentDisposition || '') + '\n' + combined;
    if (/[a-zA-Z0-9_.-]+\.(?:exe|scr|vbs|js|bat|cmd|ps1|docm|xlsm|iso|html|zip|rar)\b/i.test(attText)) {
      addReason('Message contains an unexpected or potentially risky attachment reference.', 22);
    }

    let color = 'green';
    let verdict = 'Looks Less Suspicious';
    let guidance = 'No common warning signs were found in this text. However, an email can still be fraudulent even if no warning signs are found — always confirm unexpected requests directly.';

    if (score >= 50 || (reasons.length >= 3)) {
      color = 'red';
      verdict = 'Highly Suspicious';
      guidance = 'Do not click any links, open attachments, or reply with personal details. If this claims to be from a company you use, contact them directly through their official website or phone number.';
    } else if (reasons.length >= 1) {
      color = 'yellow';
      verdict = 'Needs Attention';
      guidance = 'One or more details look questionable. Verify the sender through another trusted method before clicking links or sharing any information.';
    }

    return {
      color: color,
      verdict: verdict,
      guidance: guidance,
      reasons: reasons.slice(0, 5),
      sanitizedBody: parsed.body,
      urls: parsed.urls
    };
  }

  global.CyberGuardPhishingAnalyzer = {
    MAX_FILE_BYTES: MAX_FILE_BYTES,
    SAMPLE_SUSPICIOUS_EMAIL: SAMPLE_SUSPICIOUS_EMAIL,
    validateEmailFile: validateEmailFile,
    formatBytes: formatBytes,
    parseRawEmail: parseRawEmail,
    analyzeParsedEmail: analyzeParsedEmail
  };
})(window);
