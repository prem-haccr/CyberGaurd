/**
 * CYBERGUARD - Simple Password Strength Checker UI
 * Never stores, transmits, or logs passwords; clears input on page leave.
 */
(function (global) {
  'use strict';

  function getAnalyzer() { return global.CyberGuardPasswordAnalyzer; }
  function getGenerator() { return global.CyberGuardPasswordGenerator; }
  function escapeHtml(v) { return global.CyberGuardUtils ? global.CyberGuardUtils.escapeHtml(v) : String(v); }

  let isVisible = false;
  let lastGeneratedPassword = '';

  function renderResult(res) {
    const pillEl = document.getElementById('pwCategoryPill');
    const summaryEl = document.getElementById('pwSummaryText');
    const meterEl = document.getElementById('pwStrengthFill');
    const reasonsEl = document.getElementById('pwReasonsList');
    const suggestionsEl = document.getElementById('pwSuggestionsList');

    if (pillEl) {
      pillEl.textContent = res.isEmpty ? 'Waiting for input' : res.category;
      pillEl.className = 'pw-pill ' + (res.color === 'green' ? 'pw-pill-green' : res.color === 'yellow' ? 'pw-pill-yellow' : 'pw-pill-red');
    }

    if (summaryEl) {
      summaryEl.textContent = res.summary;
    }

    if (meterEl) {
      meterEl.style.width = res.score + '%';
      const fillClass =
        res.category === 'Strong'
          ? 'strength-fill-strong'
          : res.category === 'Moderate'
            ? 'strength-fill-moderate'
            : 'strength-fill-weak';
      meterEl.className = 'strength-fill ' + fillClass;
    }

    if (reasonsEl) {
      reasonsEl.innerHTML = res.reasons.length
        ? res.reasons.map(function (r) {
            return (
              '<div class="reason-item">' +
                '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="12" y1="16" x2="12" y2="12"/><line x1="12" y1="8" x2="12.01" y2="8"/></svg>' +
                '<span>' + escapeHtml(r) + '</span>' +
              '</div>'
            );
          }).join('')
        : '<div class="reason-item"><span>Type a sample password above to see strengths and weaknesses in plain language.</span></div>';
    }

    if (suggestionsEl) {
      suggestionsEl.innerHTML = res.suggestions.map(function (s) {
        return (
          '<div class="reason-item">' +
            '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>' +
            '<span>' + escapeHtml(s) + '</span>' +
          '</div>'
        );
      }).join('');
    }
  }

  function bindEvents() {
    const input = document.getElementById('pwInput');
    const toggleBtn = document.getElementById('pwShowHideBtn');
    const clearBtn = document.getElementById('pwClearBtn');

    if (toggleBtn && input) {
      toggleBtn.addEventListener('click', function () {
        isVisible = !isVisible;
        input.type = isVisible ? 'text' : 'password';
        toggleBtn.textContent = isVisible ? 'Hide' : 'Show';
        toggleBtn.setAttribute('aria-pressed', String(isVisible));
        toggleBtn.setAttribute('aria-label', isVisible ? 'Hide password' : 'Show password');
      });
    }

    if (clearBtn && input) {
      clearBtn.addEventListener('click', function () {
        input.value = '';
        input.type = 'password';
        isVisible = false;
        if (toggleBtn) {
          toggleBtn.textContent = 'Show';
          toggleBtn.setAttribute('aria-pressed', 'false');
          toggleBtn.setAttribute('aria-label', 'Show password');
        }
        renderResult(getAnalyzer().analyzePassword(''));
      });
    }

    if (input) {
      input.addEventListener('input', function () {
        renderResult(getAnalyzer().analyzePassword(input.value));
      });

      // Clear password when leaving page
      global.addEventListener('pagehide', function () { input.value = ''; });
      global.addEventListener('beforeunload', function () { input.value = ''; });
    }

    bindGeneratorEvents();
  }

  function clearGeneratedPassword() {
    lastGeneratedPassword = '';
    const displayEl = document.getElementById('pwGeneratedDisplay');
    const panelEl = document.getElementById('pwGenResultPanel');
    const copyMsgEl = document.getElementById('pwCopyFeedback');
    if (displayEl) displayEl.textContent = '';
    if (panelEl) panelEl.style.display = 'none';
    if (copyMsgEl) copyMsgEl.style.display = 'none';
  }

  function runPasswordGeneration() {
    const generator = getGenerator();
    const analyzer = getAnalyzer();
    if (!generator || !analyzer) return;

    const lengthEl = document.getElementById('pwGenLength');
    const upperEl = document.getElementById('pwGenUpper');
    const lowerEl = document.getElementById('pwGenLower');
    const numbersEl = document.getElementById('pwGenNumbers');
    const symbolsEl = document.getElementById('pwGenSymbols');
    const errEl = document.getElementById('pwGenError');
    const panelEl = document.getElementById('pwGenResultPanel');
    const displayEl = document.getElementById('pwGeneratedDisplay');
    const pillEl = document.getElementById('pwGenStrengthPill');
    const explanationEl = document.getElementById('pwGenExplanation');
    const copyMsgEl = document.getElementById('pwCopyFeedback');

    const result = generator.generatePassword({
      length: lengthEl ? Number(lengthEl.value) : 16,
      uppercase: upperEl ? upperEl.checked : true,
      lowercase: lowerEl ? lowerEl.checked : true,
      numbers: numbersEl ? numbersEl.checked : true,
      symbols: symbolsEl ? symbolsEl.checked : true
    });

    if (!result.ok) {
      if (errEl) {
        errEl.style.display = 'block';
        errEl.textContent = result.error;
      }
      clearGeneratedPassword();
      return;
    }

    if (errEl) errEl.style.display = 'none';
    if (copyMsgEl) copyMsgEl.style.display = 'none';

    lastGeneratedPassword = result.password;
    const analysis = analyzer.analyzePassword(lastGeneratedPassword);

    if (displayEl) displayEl.textContent = lastGeneratedPassword;
    if (pillEl) {
      pillEl.textContent = analysis.category;
      pillEl.className = 'pw-pill ' + (analysis.color === 'green' ? 'pw-pill-green' : analysis.color === 'yellow' ? 'pw-pill-yellow' : 'pw-pill-red');
    }
    if (explanationEl) {
      explanationEl.textContent =
        analysis.summary + ' Created with ' + result.length + ' random characters so it avoids dictionary words and predictable patterns.';
    }
    if (panelEl) panelEl.style.display = 'flex';
  }

  function copyGeneratedPassword() {
    if (!lastGeneratedPassword) return;
    const copyMsgEl = document.getElementById('pwCopyFeedback');

    function showCopied() {
      if (copyMsgEl) copyMsgEl.style.display = 'inline';
    }

    if (global.navigator && global.navigator.clipboard && global.navigator.clipboard.writeText) {
      global.navigator.clipboard.writeText(lastGeneratedPassword).then(showCopied).catch(function () {
        fallbackCopy(lastGeneratedPassword);
        showCopied();
      });
    } else {
      fallbackCopy(lastGeneratedPassword);
      showCopied();
    }
  }

  function fallbackCopy(text) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand('copy'); } catch (e) {}
    document.body.removeChild(ta);
  }

  function bindGeneratorEvents() {
    const genBtn = document.getElementById('pwGenerateBtn');
    const anotherBtn = document.getElementById('pwGenAnotherBtn');
    const copyBtn = document.getElementById('pwCopyGenBtn');

    if (genBtn) genBtn.addEventListener('click', runPasswordGeneration);
    if (anotherBtn) anotherBtn.addEventListener('click', runPasswordGeneration);
    if (copyBtn) copyBtn.addEventListener('click', copyGeneratedPassword);

    // Clear generated password from memory and DOM when leaving page
    global.addEventListener('pagehide', clearGeneratedPassword);
    global.addEventListener('beforeunload', clearGeneratedPassword);
  }

  document.addEventListener('DOMContentLoaded', function () {
    if (!getAnalyzer()) return;
    renderResult(getAnalyzer().analyzePassword(''));
    bindEvents();
  });
})(window);
