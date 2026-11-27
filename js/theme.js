/**
 * theme.js
 * 100% client-side theme manager for Security Dark Mode (default) and
 * Clean Privacy Light Mode with localStorage persistence and swatch metadata.
 * Loaded synchronously in <head> to prevent theme flash before first paint.
 */
(function (root) {
  'use strict';

  const STORAGE_KEY = 'clientshield_studio_theme_v1';
  const THEMES = Object.freeze({
    DARK: 'dark',
    LIGHT: 'light'
  });

  const PALETTES = {
    dark: {
      id: 'dark',
      name: 'Security Dark Mode',
      shortLabel: 'Dark',
      core: [
        { label: 'Background', hex: '#0B1120' },
        { label: 'Surface', hex: '#111827' },
        { label: 'Elevated', hex: '#1E293B' },
        { label: 'Border', hex: '#334155' },
        { label: 'Text', hex: '#F8FAFC' },
        { label: 'Muted', hex: '#94A3B8' },
        { label: 'Accent', hex: '#38BDF8' },
        { label: 'Verified', hex: '#10B981' }
      ],
      pii: [
        { type: 'EMAIL', label: 'Emails', hex: '#38BDF8' },
        { type: 'PHONE', label: 'Phones', hex: '#10B981' },
        { type: 'IP', label: 'IPv4/IPv6', hex: '#06B6D4' },
        { type: 'PAN', label: 'PAN', hex: '#F59E0B' },
        { type: 'AADHAAR', label: 'Aadhaar', hex: '#A855F7' },
        { type: 'CREDIT_CARD', label: 'Cards', hex: '#EF4444' }
      ]
    },
    light: {
      id: 'light',
      name: 'Clean Privacy Light Mode',
      shortLabel: 'Light',
      core: [
        { label: 'Background', hex: '#F8FAFC' },
        { label: 'Surface', hex: '#FFFFFF' },
        { label: 'Elevated', hex: '#E2E8F0' },
        { label: 'Border', hex: '#CBD5E1' },
        { label: 'Text', hex: '#0F172A' },
        { label: 'Muted', hex: '#475569' },
        { label: 'Accent', hex: '#0284C7' },
        { label: 'Verified', hex: '#059669' }
      ],
      pii: [
        { type: 'EMAIL', label: 'Emails', hex: '#0284C7' },
        { type: 'PHONE', label: 'Phones', hex: '#059669' },
        { type: 'IP', label: 'IPv4/IPv6', hex: '#0891B2' },
        { type: 'PAN', label: 'PAN', hex: '#D97706' },
        { type: 'AADHAAR', label: 'Aadhaar', hex: '#9333EA' },
        { type: 'CREDIT_CARD', label: 'Cards', hex: '#DC2626' }
      ]
    }
  };

  function normalizeTheme(value) {
    return value === THEMES.LIGHT ? THEMES.LIGHT : THEMES.DARK;
  }

  function getSavedTheme() {
    try {
      if (root.localStorage) {
        const saved = root.localStorage.getItem(STORAGE_KEY);
        if (saved === THEMES.DARK || saved === THEMES.LIGHT) {
          return saved;
        }
      }
    } catch {
      // Ignore storage restrictions
    }
    return THEMES.DARK;
  }

  function saveTheme(theme) {
    try {
      if (root.localStorage) {
        root.localStorage.setItem(STORAGE_KEY, normalizeTheme(theme));
      }
    } catch {
      // Ignore storage restrictions
    }
  }

  function applyTheme(theme) {
    const normalized = normalizeTheme(theme);
    if (typeof document !== 'undefined' && document.documentElement) {
      document.documentElement.setAttribute('data-theme', normalized);
    }
    saveTheme(normalized);
    return normalized;
  }

  function getCurrentTheme() {
    if (typeof document !== 'undefined' && document.documentElement) {
      const attr = document.documentElement.getAttribute('data-theme');
      if (attr === THEMES.DARK || attr === THEMES.LIGHT) return attr;
    }
    return getSavedTheme();
  }

  function toggleTheme() {
    const next = getCurrentTheme() === THEMES.DARK ? THEMES.LIGHT : THEMES.DARK;
    return applyTheme(next);
  }

  function getPalette(theme) {
    return PALETTES[normalizeTheme(theme || getCurrentTheme())];
  }

  // Immediately apply saved/default theme before first paint in browser
  if (typeof document !== 'undefined' && document.documentElement) {
    document.documentElement.setAttribute('data-theme', getSavedTheme());
  }

  const ThemeManager = Object.freeze({
    STORAGE_KEY,
    THEMES,
    PALETTES,
    normalizeTheme,
    getSavedTheme,
    applyTheme,
    getCurrentTheme,
    toggleTheme,
    getPalette
  });

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = ThemeManager;
  } else {
    root.PIISanitizer = root.PIISanitizer || {};
    root.PIISanitizer.ThemeManager = ThemeManager;
  }
})(typeof window !== 'undefined' ? window : globalThis);
