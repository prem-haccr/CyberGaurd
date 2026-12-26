/**
 * CYBERGUARD - Cryptographic Strong Password Generator
 * Uses Web Crypto API (crypto.getRandomValues) exclusively for secure randomness.
 * Never logs passwords or saves them to browser storage.
 */
(function (global) {
  'use strict';

  const CHAR_POOLS = {
    uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    lowercase: 'abcdefghijklmnopqrstuvwxyz',
    numbers: '0123456789',
    symbols: '!@#$%^&*()-_=+[]{}?'
  };

  const ALLOWED_LENGTHS = [12, 16, 20, 24];

  /**
   * Returns a uniformly distributed random integer in [0, maxExclusive)
   * using rejection sampling over crypto.getRandomValues().
   */
  function secureRandomInt(maxExclusive) {
    if (!global.crypto || typeof global.crypto.getRandomValues !== 'function') {
      throw new Error('Secure Web Crypto API (crypto.getRandomValues) is unavailable in this browser.');
    }
    if (maxExclusive <= 0) {
      throw new Error('Invalid random range.');
    }
    const maxValid = Math.floor(0x100000000 / maxExclusive) * maxExclusive;
    const buf = new Uint32Array(1);
    let value;
    do {
      global.crypto.getRandomValues(buf);
      value = buf[0];
    } while (value >= maxValid);
    return value % maxExclusive;
  }

  /**
   * Shuffles an array in place using Fisher-Yates with Web Crypto randomness.
   */
  function secureShuffle(arr) {
    for (let i = arr.length - 1; i > 0; i--) {
      const j = secureRandomInt(i + 1);
      const temp = arr[i];
      arr[i] = arr[j];
      arr[j] = temp;
    }
    return arr;
  }

  /**
   * Generates a random password matching selected length and character sets.
   */
  function generatePassword(options) {
    const opts = options || {};
    const requestedLen = Number(opts.length);
    const length = ALLOWED_LENGTHS.indexOf(requestedLen) !== -1 ? requestedLen : 16;

    const activePools = [];
    if (opts.uppercase) activePools.push(CHAR_POOLS.uppercase);
    if (opts.lowercase) activePools.push(CHAR_POOLS.lowercase);
    if (opts.numbers) activePools.push(CHAR_POOLS.numbers);
    if (opts.symbols) activePools.push(CHAR_POOLS.symbols);

    if (activePools.length === 0) {
      return {
        ok: false,
        error: 'Please select at least one character option (uppercase, lowercase, numbers, or special characters).'
      };
    }

    const combinedPool = activePools.join('');
    let candidate = '';

    // Draw up to 8 candidates to avoid accidental 3-char sequences or 3-char repeats
    for (let attempt = 0; attempt < 8; attempt++) {
      const chars = [];
      activePools.forEach(function (pool) {
        chars.push(pool[secureRandomInt(pool.length)]);
      });
      while (chars.length < length) {
        chars.push(combinedPool[secureRandomInt(combinedPool.length)]);
      }
      secureShuffle(chars);
      candidate = chars.join('');

      const hasTripleRepeat = /(.)\1{2,}/.test(candidate);
      const hasSimpleSeq = /(?:012|123|234|345|456|567|678|789|abc|bcd|cde|def|qwe|wer|asd|zxc)/i.test(candidate);
      if (!hasTripleRepeat && !hasSimpleSeq) {
        break;
      }
    }

    return {
      ok: true,
      password: candidate,
      length: candidate.length
    };
  }

  global.CyberGuardPasswordGenerator = {
    ALLOWED_LENGTHS: ALLOWED_LENGTHS,
    CHAR_POOLS: CHAR_POOLS,
    generatePassword: generatePassword
  };
})(window);
