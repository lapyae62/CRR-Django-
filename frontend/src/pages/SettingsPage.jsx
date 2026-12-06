import { useNavigate } from 'react-router-dom';
import ActiveSessionsCard from '../components/ActiveSessionsCard';
import ProfileSettingsPanel from '../components/ProfileSettingsPanel';
import { LogOutIcon } from '../components/Icons';
import { useAuth } from '../context/AuthContext';
import { translate } from '../i18n/translations';
import { MYANMAR_LANGUAGES, TIMEZONE_OPTIONS, usePreferences } from '../context/PreferencesContext';
import { useToast } from '../context/ToastContext';

export default function SettingsPage() {
  const { logout } = useAuth();
  const { prefs, updatePrefs, formatDateTime, t } = usePreferences();
  const { addToast } = useToast();
  const navigate = useNavigate();

  const handlePrefChange = (patch, labelKey, nextLang = prefs.language) => {
    updatePrefs(patch);
    addToast(`${translate(nextLang, labelKey)} updated.`, 'success');
  };

  const handleSignOut = async () => {
    await logout();
    navigate('/login');
  };

  return (
    <div className="container">
      <div className="page-header">
        <div>
          <h1>{t('settings_title')}</h1>
          <p className="muted" style={{ margin: '0.25rem 0 0' }}>
            {t('settings_subtitle')}
          </p>
        </div>
      </div>

      <div className="card" style={{ marginBottom: '1.5rem' }}>
        <h3>{t('system_preferences')}</h3>
        <div className="grid-3" style={{ marginTop: '0.75rem' }}>
          <div className="form-group">
            <label htmlFor="pref-appearance">{t('appearance')}</label>
            <select
              id="pref-appearance"
              className="form-control"
              value={prefs.appearance}
              onChange={(e) => handlePrefChange({ appearance: e.target.value }, 'appearance')}
            >
              <option value="light">{t('theme_light')}</option>
              <option value="dark">{t('theme_dark')}</option>
              <option value="system">{t('theme_system')}</option>
            </select>
          </div>

          <div className="form-group">
            <label htmlFor="pref-timezone">{t('timezone')}</label>
            <select
              id="pref-timezone"
              className="form-control"
              value={prefs.timezone}
              onChange={(e) => handlePrefChange({ timezone: e.target.value }, 'timezone')}
            >
              {TIMEZONE_OPTIONS.map((tz) => (
                <option key={tz.value} value={tz.value}>{tz.label}</option>
              ))}
            </select>
          </div>

          <div className="form-group">
            <label htmlFor="pref-date-format">{t('date_format')}</label>
            <select
              id="pref-date-format"
              className="form-control"
              value={prefs.dateFormat}
              onChange={(e) => handlePrefChange({ dateFormat: e.target.value }, 'date_format')}
            >
              <option value="DD/MM/YYYY">DD/MM/YYYY</option>
              <option value="YYYY-MM-DD">YYYY-MM-DD</option>
              <option value="MMM D, YYYY">MMM D, YYYY</option>
            </select>
          </div>

          <div className="form-group">
            <label htmlFor="pref-time-format">{t('time_format')}</label>
            <select
              id="pref-time-format"
              className="form-control"
              value={prefs.timeFormat}
              onChange={(e) => handlePrefChange({ timeFormat: e.target.value }, 'time_format')}
            >
              <option value="12h">{t('time_12h')}</option>
              <option value="24h">{t('time_24h')}</option>
            </select>
          </div>

          <div className="form-group">
            <label htmlFor="pref-language">{t('language_label')}</label>
            <select
              id="pref-language"
              className="form-control"
              value={prefs.language}
              onChange={(e) => handlePrefChange({ language: e.target.value }, 'language_label', e.target.value)}
            >
              {MYANMAR_LANGUAGES.map((lang) => (
                <option key={lang.code} value={lang.code}>{lang.label}</option>
              ))}
            </select>
          </div>

          <div className="form-group">
            <label>{t('live_datetime_preview')}</label>
            <div className="form-control" style={{ background: 'var(--surface-alt)' }}>
              {formatDateTime(new Date().toISOString())}
            </div>
          </div>
        </div>
      </div>

      <ActiveSessionsCard />

      <ProfileSettingsPanel />

      <div className="signout-footer">
        <button
          type="button"
          className="circle-signout-btn"
          aria-label={t('sign_out')}
          title={t('sign_out')}
          onClick={handleSignOut}
        >
          <LogOutIcon size={20} />
        </button>
        <span className="muted" style={{ fontSize: '0.82rem', fontWeight: 600 }}>
          {t('sign_out')}
        </span>
      </div>
    </div>
  );
}
