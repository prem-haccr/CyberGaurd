/**
 * CYBERGUARD - Simple Website Safety Checker UI
 */
(function (global) {
  'use strict';

  function getEngine() { return global.CyberGuardUrlEngine; }
  function escapeHtml(v) { return global.CyberGuardUtils ? global.CyberGuardUtils.escapeHtml(v) : String(v); }

  function renderExamples() {
    const container = document.getElementById('urlExamplesList');
    if (!container || !getEngine()) return;

    container.innerHTML = getEngine().EXAMPLE_URLS.map(function (item, idx) {
      return '<button type="button" class="btn btn-secondary btn-sm url-example-btn" data-idx="' + idx + '">' + escapeHtml(item.label) + '</button>';
    }).join('');

    container.querySelectorAll('.url-example-btn').forEach(function (btn) {
      btn.addEventListener('click', function () {
        const example = getEngine().EXAMPLE_URLS[Number(btn.getAttribute('data-idx'))];
        const input = document.getElementById('urlInput');
        if (example && input) {
          input.value = example.url;
          handleCheckUrl(example.url);
        }
      });
    });
  }

  function handleCheckUrl(rawUrl) {
    const resultCard = document.getElementById('urlResultCard');
    if (!resultCard || !getEngine()) return;

    const result = getEngine().analyzeUrl(rawUrl);

    if (!result.isValid) {
      resultCard.style.display = 'block';
      resultCard.innerHTML =
        '<div class="result-banner result-banner-yellow">' +
          '<div class="result-heading">Please Check Your Link</div>' +
          '<p>' + escapeHtml(result.error) + '</p>' +
        '</div>';
      return;
    }

    const bannerClass =
      result.color === 'red'
        ? 'result-banner-red'
        : result.color === 'yellow'
          ? 'result-banner-yellow'
          : 'result-banner-green';

    const statusBadgeText =
      result.color === 'red'
        ? 'High Warning'
        : result.color === 'yellow'
          ? 'Caution Needed'
          : 'Low Warning';

    const statusIcon =
      result.color === 'red'
        ? '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="15" y1="9" x2="9" y2="15"/><line x1="9" y1="9" x2="15" y2="15"/></svg>'
        : result.color === 'yellow'
          ? '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>'
          : '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>';

    const reasonsHtml = result.reasons.length
      ? '<div class="reasons-list">' +
          result.reasons.map(function (reason) {
            return (
              '<div class="reason-item">' +
                '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>' +
                '<span>' + escapeHtml(reason) + '</span>' +
              '</div>'
            );
          }).join('') +
        '</div>'
      : '<div class="reason-item"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg><span>Uses an encrypted HTTPS connection and shows a standard website address structure.</span></div>';

    resultCard.style.display = 'block';
    resultCard.innerHTML =
      '<div style="display:flex; flex-direction:column; gap:1.25rem;">' +
        '<div class="result-banner ' + bannerClass + '">' +
          '<span class="result-status-tag">' + escapeHtml(statusBadgeText) + '</span>' +
          '<div class="result-heading">' + statusIcon + '<span>' + escapeHtml(result.headline) + '</span></div>' +
          '<p>' + escapeHtml(result.guidance) + '</p>' +
        '</div>' +

        '<div>' +
          '<h2 style="font-size:1.05rem; margin-bottom:0.65rem;">What We Noticed</h2>' +
          reasonsHtml +
        '</div>' +

        '<div class="two-col-grid">' +
          '<div class="card" style="padding:1rem; background:var(--bg-page);">' +
            '<div class="text-muted" style="font-size:0.82rem;">Connection Type</div>' +
            '<div class="font-mono" style="font-weight:700; margin-top:2px;">' + escapeHtml(result.protocol) + '</div>' +
          '</div>' +
          '<div class="card" style="padding:1rem; background:var(--bg-page);">' +
            '<div class="text-muted" style="font-size:0.82rem;">Website Name</div>' +
            '<div class="font-mono" style="font-weight:700; word-break:break-all; margin-top:2px;">' + escapeHtml(result.hostname) + '</div>' +
          '</div>' +
        '</div>' +

        '<div class="info-note">' +
          '<strong>Important note:</strong> This tool performs basic checks inside your browser and never opens or visits the link. It cannot guarantee that any website is 100% safe.' +
        '</div>' +
      '</div>';
  }

  function bindEvents() {
    const input = document.getElementById('urlInput');
    const checkBtn = document.getElementById('checkWebsiteBtn');
    const clearBtn = document.getElementById('clearWebsiteBtn');
    const resultCard = document.getElementById('urlResultCard');

    if (checkBtn && input) {
      checkBtn.addEventListener('click', function () {
        handleCheckUrl(input.value);
      });
      input.addEventListener('keydown', function (e) {
        if (e.key === 'Enter') {
          e.preventDefault();
          handleCheckUrl(input.value);
        }
      });
    }

    if (clearBtn && input) {
      clearBtn.addEventListener('click', function () {
        input.value = '';
        if (resultCard) {
          resultCard.style.display = 'none';
          resultCard.innerHTML = '';
        }
      });
    }
  }

  document.addEventListener('DOMContentLoaded', function () {
    renderExamples();
    bindEvents();
  });
})(window);
