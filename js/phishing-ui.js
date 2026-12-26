/**
 * CYBERGUARD - Simple Email Safety Checker UI
 */
(function (global) {
  'use strict';

  function getAnalyzer() { return global.CyberGuardPhishingAnalyzer; }
  function escapeHtml(v) { return global.CyberGuardUtils ? global.CyberGuardUtils.escapeHtml(v) : String(v); }

  function runAnalysis(rawText) {
    const resultCard = document.getElementById('emailResultCard');
    if (!resultCard || !getAnalyzer()) return;

    const trimmed = String(rawText || '').trim();
    if (!trimmed) {
      resultCard.style.display = 'block';
      resultCard.innerHTML =
        '<div class="result-banner result-banner-yellow">' +
          '<div class="result-heading">Please Paste an Email or Message</div>' +
          '<p>Paste the text of an email or upload a .eml or .txt file above, then click Analyze Email.</p>' +
        '</div>';
      return;
    }

    const parsed = getAnalyzer().parseRawEmail(trimmed);
    const res = getAnalyzer().analyzeParsedEmail(parsed);

    const bannerClass =
      res.color === 'red'
        ? 'result-banner-red'
        : res.color === 'yellow'
          ? 'result-banner-yellow'
          : 'result-banner-green';

    const statusBadgeText =
      res.color === 'red'
        ? 'High Warning'
        : res.color === 'yellow'
          ? 'Caution Needed'
          : 'Lower Warning';

    const statusIcon =
      res.color === 'red'
        ? '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>'
        : res.color === 'yellow'
          ? '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>'
          : '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>';

    const reasonsHtml = res.reasons.length
      ? '<div class="reasons-list">' +
          res.reasons.map(function (r) {
            return (
              '<div class="reason-item">' +
                '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>' +
                '<span>' + escapeHtml(r) + '</span>' +
              '</div>'
            );
          }).join('') +
        '</div>'
      : '<div class="reason-item"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg><span>No common urgency, payment, or sender warning signs were found in this text.</span></div>';

    resultCard.style.display = 'block';
    resultCard.innerHTML =
      '<div style="display:flex; flex-direction:column; gap:1.25rem;">' +
        '<div class="result-banner ' + bannerClass + '">' +
          '<span class="result-status-tag">' + escapeHtml(statusBadgeText) + '</span>' +
          '<div class="result-heading">' + statusIcon + '<span>' + escapeHtml(res.verdict) + '</span></div>' +
          '<p>' + escapeHtml(res.guidance) + '</p>' +
        '</div>' +

        '<div>' +
          '<h2 style="font-size:1.05rem; margin-bottom:0.65rem;">What We Noticed</h2>' +
          reasonsHtml +
        '</div>' +

        '<div class="info-note">' +
          '<strong>Remember:</strong> An email can still be fraudulent even if no warning signs are found. Never share passwords, banking details, or one-time codes (OTPs), and avoid clicking unexpected links.' +
        '</div>' +
      '</div>';
  }

  function handleFile(file) {
    const analyzer = getAnalyzer();
    const errEl = document.getElementById('emailFileError');
    const infoEl = document.getElementById('emailFileName');
    const textarea = document.getElementById('emailTextarea');
    if (!analyzer) return;

    const check = analyzer.validateEmailFile(file);
    if (!check.valid) {
      if (infoEl) infoEl.textContent = '';
      if (errEl) {
        errEl.style.display = 'block';
        errEl.textContent = check.error;
      }
      return;
    }

    if (errEl) errEl.style.display = 'none';
    if (infoEl) {
      infoEl.textContent = 'Selected file: ' + file.name + ' (' + analyzer.formatBytes(file.size) + ')';
    }

    const reader = new FileReader();
    reader.onload = function (ev) {
      const content = String(ev.target && ev.target.result ? ev.target.result : '');
      if (textarea) textarea.value = content.slice(0, 20000);
      runAnalysis(content);
    };
    reader.onerror = function () {
      if (errEl) {
        errEl.style.display = 'block';
        errEl.textContent = 'Could not read that file on your device.';
      }
    };
    reader.readAsText(file);
  }

  function bindEvents() {
    const textarea = document.getElementById('emailTextarea');
    const analyzeBtn = document.getElementById('analyzeEmailBtn');
    const clearBtn = document.getElementById('clearEmailBtn');
    const sampleBtn = document.getElementById('tryExampleEmailBtn');
    const dropbox = document.getElementById('emailUploadBox');
    const fileInput = document.getElementById('emailFileInput');
    const browseBtn = document.getElementById('browseEmailBtn');
    const resultCard = document.getElementById('emailResultCard');
    const errEl = document.getElementById('emailFileError');
    const infoEl = document.getElementById('emailFileName');

    if (analyzeBtn && textarea) {
      analyzeBtn.addEventListener('click', function () {
        runAnalysis(textarea.value);
      });
    }

    if (sampleBtn && textarea) {
      sampleBtn.addEventListener('click', function () {
        textarea.value = getAnalyzer().SAMPLE_SUSPICIOUS_EMAIL;
        runAnalysis(textarea.value);
      });
    }

    if (clearBtn && textarea) {
      clearBtn.addEventListener('click', function () {
        textarea.value = '';
        if (fileInput) fileInput.value = '';
        if (infoEl) infoEl.textContent = '';
        if (errEl) errEl.style.display = 'none';
        if (resultCard) {
          resultCard.style.display = 'none';
          resultCard.innerHTML = '';
        }
      });
    }

    if (browseBtn && fileInput) {
      browseBtn.addEventListener('click', function () { fileInput.click(); });
    }
    if (fileInput) {
      fileInput.addEventListener('change', function () {
        if (fileInput.files && fileInput.files[0]) handleFile(fileInput.files[0]);
      });
    }
    if (dropbox) {
      dropbox.addEventListener('dragover', function (e) { e.preventDefault(); dropbox.classList.add('is-dragover'); });
      dropbox.addEventListener('dragleave', function () { dropbox.classList.remove('is-dragover'); });
      dropbox.addEventListener('drop', function (e) {
        e.preventDefault();
        dropbox.classList.remove('is-dragover');
        if (e.dataTransfer && e.dataTransfer.files[0]) handleFile(e.dataTransfer.files[0]);
      });
    }
  }

  document.addEventListener('DOMContentLoaded', bindEvents);
})(window);
