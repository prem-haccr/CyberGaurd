/**
 * CYBERGUARD - Shared Navigation, Day/Night Theme Toggle & Safe Utilities
 */
(function (global) {
  'use strict';

  const THEME_KEY = 'cyberguard_theme';

  const MOON_ICON =
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
      '<path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"/>' +
    '</svg>';

  const SUN_ICON =
    '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' +
      '<circle cx="12" cy="12" r="5"/>' +
      '<line x1="12" y1="1" x2="12" y2="3"/>' +
      '<line x1="12" y1="21" x2="12" y2="23"/>' +
      '<line x1="4.22" y1="4.22" x2="5.64" y2="5.64"/>' +
      '<line x1="18.36" y1="18.36" x2="19.78" y2="19.78"/>' +
      '<line x1="1" y1="12" x2="3" y2="12"/>' +
      '<line x1="21" y1="12" x2="23" y2="12"/>' +
      '<line x1="4.22" y1="19.78" x2="5.64" y2="18.36"/>' +
      '<line x1="18.36" y1="5.64" x2="19.78" y2="4.22"/>' +
    '</svg>';

  function escapeHtml(text) {
    return String(text == null ? '' : text)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function readSavedTheme() {
    try {
      const saved = global.localStorage ? global.localStorage.getItem(THEME_KEY) : null;
      return saved === 'day' || saved === 'night' ? saved : null;
    } catch (e) {
      return null;
    }
  }

  function saveTheme(theme) {
    try {
      if (global.localStorage) {
        global.localStorage.setItem(THEME_KEY, theme);
      }
    } catch (e) {
      // Ignore storage restrictions gracefully
    }
  }

  /**
   * Resolves initial theme:
   * 1. Use saved preference if present
   * 2. Otherwise respect OS dark preference if set, defaulting to Day Mode
   */
  function resolveInitialTheme() {
    const saved = readSavedTheme();
    if (saved) {
      return saved;
    }
    if (global.matchMedia && global.matchMedia('(prefers-color-scheme: dark)').matches) {
      return 'night';
    }
    return 'day';
  }

  function applyTheme(theme) {
    const normalized = theme === 'night' ? 'night' : 'day';
    if (document.documentElement) {
      document.documentElement.setAttribute('data-theme', normalized);
    }
    updateThemeToggleUi(normalized);
    return normalized;
  }

  function updateThemeToggleUi(theme) {
    const btn = document.getElementById('themeToggleBtn');
    if (!btn) return;
    const isNight = theme === 'night';
    const label = isNight ? 'Switch to Day Mode' : 'Switch to Night Mode';
    btn.innerHTML = isNight ? SUN_ICON : MOON_ICON;
    btn.setAttribute('aria-label', label);
    btn.setAttribute('title', label);
    btn.setAttribute('aria-pressed', String(isNight));
  }

  function initThemeToggle() {
    const initial = resolveInitialTheme();
    applyTheme(initial);

    const btn = document.getElementById('themeToggleBtn');
    if (btn) {
      btn.addEventListener('click', function () {
        const current = document.documentElement.getAttribute('data-theme') === 'night' ? 'night' : 'day';
        const next = current === 'night' ? 'day' : 'night';
        applyTheme(next);
        saveTheme(next);
      });
    }
  }

  function initNavigation() {
    const activePage = document.body.getAttribute('data-page');
    if (activePage) {
      document.querySelectorAll('.nav-link[data-nav]').forEach(function (link) {
        if (link.getAttribute('data-nav') === activePage) {
          link.classList.add('is-active');
          link.setAttribute('aria-current', 'page');
        } else {
          link.classList.remove('is-active');
          link.removeAttribute('aria-current');
        }
      });
    }

    const menuBtn = document.getElementById('mobileMenuBtn');
    const drawer = document.getElementById('mobileDrawer');
    if (menuBtn && drawer) {
      function closeDrawer() {
        drawer.classList.remove('is-open');
        menuBtn.setAttribute('aria-expanded', 'false');
        menuBtn.setAttribute('aria-label', 'Open navigation menu');
      }

      menuBtn.addEventListener('click', function () {
        const isOpen = drawer.classList.toggle('is-open');
        menuBtn.setAttribute('aria-expanded', String(isOpen));
        menuBtn.setAttribute('aria-label', isOpen ? 'Close navigation menu' : 'Open navigation menu');
      });

      drawer.querySelectorAll('a').forEach(function (link) {
        link.addEventListener('click', closeDrawer);
      });

      document.addEventListener('keydown', function (e) {
        if (e.key === 'Escape' && drawer.classList.contains('is-open')) {
          closeDrawer();
          menuBtn.focus();
        }
      });
    }
  }

  // Apply theme immediately to minimize flash, then bind controls on DOM ready
  applyTheme(resolveInitialTheme());

  document.addEventListener('DOMContentLoaded', function () {
    initThemeToggle();
    initNavigation();
  });

  global.CyberGuardUtils = {
    escapeHtml: escapeHtml,
    applyTheme: applyTheme,
    resolveInitialTheme: resolveInitialTheme
  };
})(window);
