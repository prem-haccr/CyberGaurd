/**
 * CYBERGUARD - Simple Local Password Strength Checker Engine
 * Never stores, transmits, or logs any password values.
 */
(function (global) {
  'use strict';

  const COMMON_PASSWORDS = [
    'password', '123456', '12345678', '123456789', '1234567890', 'qwerty',
    'qwertyuiop', 'admin', 'admin123', 'admin123456', 'letmein', 'welcome',
    'iloveyou', 'monkey', 'dragon', 'passw0rd', 'password123', 'p@ssw0rd',
    'p@ssword', 'abc123', '111111', '000000', 'changeme', 'trustno1', 'football'
  ];

  const DICTIONARY_WORDS = [
    'password', 'admin', 'welcome', 'summer', 'winter', 'spring', 'autumn',
    'cyber', 'security', 'company', 'master', 'shadow', 'secret', 'dragon',
    'sunshine', 'football', 'baseball', 'chocolate', 'freedom', 'access',
    'account', 'system', 'network', 'login', 'pass', 'qwerty', 'office'
  ];

  const KEYBOARD_SEQUENCES = ['qwerty', 'asdfgh', 'zxcvbn', 'qazwsx', '123456', '654321', '098765'];

  const PRACTICAL_SUGGESTIONS = [
    'Use at least 12–16 characters.',
    'Avoid names and birthdays.',
    'Avoid common passwords.',
    'Use a unique password for every account.',
    'Consider using a reputable password manager.'
  ];

  function normalizeLeet(str) {
    return str
      .toLowerCase()
      .replace(/@/g, 'a')
      .replace(/0/g, 'o')
      .replace(/1/g, 'i')
      .replace(/3/g, 'e')
      .replace(/\$/g, 's')
      .replace(/5/g, 's')
      .replace(/7/g, 't')
      .replace(/!/g, 'i');
  }

  function hasSequentialChars(str) {
    const lower = str.toLowerCase();
    for (let i = 0; i < KEYBOARD_SEQUENCES.length; i++) {
      if (lower.indexOf(KEYBOARD_SEQUENCES[i]) !== -1) {
        return true;
      }
    }
    for (let i = 0; i <= lower.length - 3; i++) {
      const a = lower.charCodeAt(i);
      const b = lower.charCodeAt(i + 1);
      const c = lower.charCodeAt(i + 2);
      const isAlphaNum = /[a-z0-9]/.test(lower[i]) && /[a-z0-9]/.test(lower[i + 1]) && /[a-z0-9]/.test(lower[i + 2]);
      if (isAlphaNum && ((b === a + 1 && c === b + 1) || (b === a - 1 && c === b - 1))) {
        return true;
      }
    }
    return false;
  }

  function hasRepeatedChars(str) {
    if (/(.)\1{2,}/.test(str)) {
      return true;
    }
    if (str.length >= 6) {
      const uniqueCount = new Set(str.split('')).size;
      if (uniqueCount / str.length < 0.45) {
        return true;
      }
    }
    return false;
  }

  function hasPredictableWord(str) {
    const lower = str.toLowerCase();
    const deLeet = normalizeLeet(str);
    const matched = DICTIONARY_WORDS.some(function (word) {
      return lower.indexOf(word) !== -1 || deLeet.indexOf(word) !== -1;
    });
    const hasYearOrTail = /(?:19\d{2}|20\d{2}|123|1234|!)$/.test(lower);
    return matched && (str.length < 18 || hasYearOrTail);
  }

  /**
   * Evaluates a password locally and returns one of 4 clear categories:
   * Very Weak, Weak, Moderate, or Strong.
   */
  function analyzePassword(input) {
    const pw = String(input || '');
    if (pw.length === 0) {
      return {
        isEmpty: true,
        score: 0,
        category: 'Very Weak',
        color: 'red',
        summary: 'Type a password above to see how strong it is.',
        reasons: [],
        suggestions: PRACTICAL_SUGGESTIONS
      };
    }

    const len = pw.length;
    const hasUpper = /[A-Z]/.test(pw);
    const hasLower = /[a-z]/.test(pw);
    const hasNumber = /[0-9]/.test(pw);
    const hasSpecial = /[^A-Za-z0-9]/.test(pw);
    const typeCount = (hasUpper ? 1 : 0) + (hasLower ? 1 : 0) + (hasNumber ? 1 : 0) + (hasSpecial ? 1 : 0);

    const repeated = hasRepeatedChars(pw);
    const sequential = hasSequentialChars(pw);
    const lower = pw.toLowerCase();
    const deLeet = normalizeLeet(pw);
    const isCommon = COMMON_PASSWORDS.indexOf(lower) !== -1 || COMMON_PASSWORDS.indexOf(deLeet) !== -1;
    const predictableWord = hasPredictableWord(pw);

    let score = 0;
    if (len >= 16) score += 40;
    else if (len >= 12) score += 30;
    else if (len >= 8) score += 16;
    else score += 6;

    score += typeCount * 12;
    if (!repeated) score += 4;
    if (!sequential) score += 4;
    if (!isCommon) score += 2;
    if (!predictableWord) score += 2;

    if (repeated) score -= 18;
    if (sequential) score -= 18;
    if (predictableWord) score -= 20;
    if (isCommon) score = Math.min(score, 12);
    score = Math.max(0, Math.min(100, score));

    let category = 'Very Weak';
    let color = 'red';
    let summary = 'Your password is very weak and easy to guess.';

    if (score >= 75) {
      category = 'Strong';
      color = 'green';
      summary = 'Your password is strong.';
    } else if (score >= 50) {
      category = 'Moderate';
      color = 'yellow';
      summary = 'Your password is moderate, but could be stronger.';
    } else if (score >= 25) {
      category = 'Weak';
      color = 'red';
      summary = 'Your password is weak and easier to guess.';
    }

    const reasons = [];
    if (len >= 12) {
      reasons.push('Good password length (' + len + ' characters).');
    } else {
      reasons.push('Short password length (' + len + ' characters) makes it easier to guess.');
    }

    if (typeCount >= 3) {
      reasons.push('Includes different character types (letters, numbers, or symbols).');
    } else {
      reasons.push('Uses limited character variety — mixing letters, numbers, and symbols helps.');
    }

    if (isCommon) {
      reasons.push('Matches a very common password that attackers try first.');
    } else if (repeated) {
      reasons.push('Contains repeated characters (such as "aaa" or "111").');
    } else if (sequential) {
      reasons.push('Contains predictable sequences (such as "1234" or "qwerty").');
    } else if (predictableWord) {
      reasons.push('Contains a common word or predictable pattern.');
    } else {
      reasons.push('No obvious common pattern detected.');
    }

    return {
      isEmpty: false,
      score: score,
      category: category,
      color: color,
      summary: summary,
      reasons: reasons,
      suggestions: PRACTICAL_SUGGESTIONS
    };
  }

  global.CyberGuardPasswordAnalyzer = {
    PRACTICAL_SUGGESTIONS: PRACTICAL_SUGGESTIONS,
    analyzePassword: analyzePassword
  };
})(window);
