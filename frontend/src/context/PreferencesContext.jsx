import { createContext, useContext, useEffect, useState } from 'react';
import { useAuth } from './AuthContext';
import { translate, translateNotification } from '../i18n/translations';

export const MYANMAR_LANGUAGES = [
  { code: 'en', label: 'English' },
  { code: 'my', label: 'Myanmar / Burmese (မြန်မာဘာသာ)' },
  { code: 'shn', label: 'Shan (တႆး)' },
  { code: 'ksw', label: "S'gaw Karen (စှီၤ)" },
  { code: 'pwo', label: 'Pwo Karen (ဖၠုံ)' },
  { code: 'kac', label: 'Kachin / Jingpho (Jinghpaw)' },
  { code: 'eky', label: 'Kayah / Karenni (ꤊꤢ꤬ꤛꤢ꤭)' },
  { code: 'kyu', label: 'Western Kayah' },
  { code: 'cnh', label: 'Chin - Hakha (Laiholh)' },
  { code: 'ctd', label: 'Chin - Tedim (Zomi)' },
  { code: 'mnw', label: 'Mon (ဘာသာမန်)' },
  { code: 'rki', label: 'Rakhine (ရခိုင်ဘာသာ)' },
  { code: 'blk', label: "Pa'O (ပအိုဝ်ႏဘာႏသာႏ)" },
  { code: 'pce', label: "Palaung / Ta'ang (တအာင်း)" },
  { code: 'wbm', label: 'Wa (Vax)' },
  { code: 'lhu', label: 'Lahu (Laho)' },
  { code: 'ahk', label: 'Akha' },
  { code: 'pdu', label: 'Kayan (Padaung)' },
  { code: 'nag', label: 'Naga' },
  { code: 'int', label: 'Intha (အင်းသား)' },
  { code: 'tco', label: 'Taungyo (တောင်ရိုး)' },
  { code: 'dan', label: 'Danu (ဓနု)' },
  { code: 'mkn', label: 'Moken (Salon)' },
];

export const TIMEZONE_OPTIONS = [
  { value: 'Asia/Yangon', label: 'Myanmar Time — Asia/Yangon (UTC+06:30)' },
  { value: 'UTC', label: 'Coordinated Universal Time — UTC' },
  { value: 'Asia/Bangkok', label: 'Indochina Time — Asia/Bangkok (UTC+07:00)' },
  { value: 'Asia/Singapore', label: 'Singapore Time — Asia/Singapore (UTC+08:00)' },
];

const DEFAULT_PREFS = {
  appearance: 'light',
  timezone: 'Asia/Yangon',
  dateFormat: 'DD/MM/YYYY',
  timeFormat: '12h',
  language: 'en',
};

function storageKeyForUser(userId) {
  return userId ? `crr_system_preferences_user_${userId}` : null;
}

function loadUserPrefs(userId) {
  const key = storageKeyForUser(userId);
  if (!key) return DEFAULT_PREFS;
  try {
    const saved = window.localStorage.getItem(key);
    return saved ? { ...DEFAULT_PREFS, ...JSON.parse(saved) } : DEFAULT_PREFS;
  } catch {
    return DEFAULT_PREFS;
  }
}

const PreferencesContext = createContext(null);

export function PreferencesProvider({ children }) {
  const { user } = useAuth();
  const userId = user?.id || null;
  const [prefs, setPrefs] = useState(() => loadUserPrefs(userId));

  // Reload account-specific preferences when user logs in, logs out, or switches accounts
  useEffect(() => {
    setPrefs(loadUserPrefs(userId));
  }, [userId]);

  useEffect(() => {
    const activePrefs = userId ? prefs : DEFAULT_PREFS;
    const key = storageKeyForUser(userId);
    if (key) {
      try {
        window.localStorage.setItem(key, JSON.stringify(activePrefs));
      } catch {
        // ignore storage errors
      }
    }

    const applyTheme = () => {
      let resolvedTheme = activePrefs.appearance;
      if (resolvedTheme === 'system') {
        resolvedTheme = window.matchMedia?.('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
      }
      document.documentElement.setAttribute('data-theme', resolvedTheme);
    };

    applyTheme();
    document.documentElement.setAttribute('lang', activePrefs.language || 'en');

    const media = window.matchMedia?.('(prefers-color-scheme: dark)');
    if (activePrefs.appearance === 'system' && media?.addEventListener) {
      media.addEventListener('change', applyTheme);
      return () => media.removeEventListener('change', applyTheme);
    }
    return undefined;
  }, [prefs, userId]);

  const effectivePrefs = userId ? prefs : DEFAULT_PREFS;

  const updatePrefs = (patch) => {
    if (!userId) return;
    setPrefs((prev) => ({ ...prev, ...patch }));
  };

  const t = (key, vars = null) => translate(effectivePrefs.language, key, vars);
  const tn = (notif) => translateNotification(effectivePrefs.language, notif);

  const formatDateTime = (isoString) => {
    if (!isoString) return '—';
    const d = new Date(isoString);
    if (Number.isNaN(d.getTime())) return isoString;
    try {
      const tz = effectivePrefs.timezone || 'Asia/Yangon';
      const hour12 = effectivePrefs.timeFormat === '12h';
      const timeStr = new Intl.DateTimeFormat('en-US', {
        timeZone: tz,
        hour: '2-digit',
        minute: '2-digit',
        hour12,
      }).format(d);

      if (effectivePrefs.dateFormat === 'YYYY-MM-DD') {
        const parts = new Intl.DateTimeFormat('en-CA', {
          timeZone: tz,
          year: 'numeric',
          month: '2-digit',
          day: '2-digit',
        }).formatToParts(d);
        const y = parts.find((p) => p.type === 'year')?.value;
        const m = parts.find((p) => p.type === 'month')?.value;
        const day = parts.find((p) => p.type === 'day')?.value;
        return `${y}-${m}-${day}, ${timeStr}`;
      }

      if (effectivePrefs.dateFormat === 'MMM D, YYYY') {
        const dateStr = new Intl.DateTimeFormat('en-US', {
          timeZone: tz,
          year: 'numeric',
          month: 'short',
          day: 'numeric',
        }).format(d);
        return `${dateStr}, ${timeStr}`;
      }

      const dateStr = new Intl.DateTimeFormat('en-GB', {
        timeZone: tz,
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
      }).format(d);
      return `${dateStr}, ${timeStr}`;
    } catch {
      return d.toLocaleString();
    }
  };

  return (
    <PreferencesContext.Provider value={{ prefs: effectivePrefs, updatePrefs, formatDateTime, t, tn }}>
      {children}
    </PreferencesContext.Provider>
  );
}

export function usePreferences() {
  const ctx = useContext(PreferencesContext);
  return ctx || {
    prefs: DEFAULT_PREFS,
    updatePrefs: () => {},
    formatDateTime: (v) => v || '—',
    t: (key, vars = null) => translate('en', key, vars),
    tn: (notif) => ({ title: notif?.title || '', message: notif?.message || '' }),
  };
}
