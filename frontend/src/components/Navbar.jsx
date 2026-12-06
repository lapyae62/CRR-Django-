import { useEffect, useState } from 'react';
import { Link, NavLink, useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { MYANMAR_LANGUAGES, usePreferences } from '../context/PreferencesContext';
import { useToast } from '../context/ToastContext';
import { apiRequest } from '../api/client';
import { BellIcon, MoonIcon, ShieldIcon, SunIcon } from './Icons';

const DUTY_OPTIONS = [
  { value: 'On Duty', key: 'duty_on_duty', dotClass: 'duty-dot-on' },
  { value: 'On Patrol', key: 'duty_on_patrol', dotClass: 'duty-dot-patrol' },
  { value: 'Off Duty', key: 'duty_off_duty', dotClass: 'duty-dot-off' },
];

export default function Navbar() {
  const { user, refreshUser, isLowerOfficer, isHigherOfficer, isAdmin } = useAuth();
  const { prefs, updatePrefs, t, tn } = usePreferences();
  const { addToast } = useToast();
  const [notifOpen, setNotifOpen] = useState(false);
  const [dutyOpen, setDutyOpen] = useState(false);
  const [langOpen, setLangOpen] = useState(false);
  const [notifications, setNotifications] = useState([]);
  const [unreadCount, setUnreadCount] = useState(0);
  const navigate = useNavigate();

  useEffect(() => {
    if (!user) {
      setNotifOpen(false);
      setDutyOpen(false);
      setLangOpen(false);
      return;
    }
    let active = true;
    const loadNotifs = () => {
      apiRequest('/api/notifications/')
        .then((data) => {
          if (active) {
            setNotifications(data.notifications || []);
            setUnreadCount(data.unread_count || 0);
          }
        })
        .catch(() => {});
    };
    loadNotifs();
    const timer = window.setInterval(loadNotifs, 30000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [user]);

  const handleMarkAllRead = async () => {
    await apiRequest('/api/notifications/mark-read/', {
      method: 'POST',
      body: { all: true },
    }).catch(() => {});
    setUnreadCount(0);
    setNotifications((prev) => prev.map((n) => ({ ...n, is_read: true })));
  };

  const handleNotifClick = async (n) => {
    if (!n.is_read) {
      await apiRequest('/api/notifications/mark-read/', {
        method: 'POST',
        body: { notification_id: n.id },
      }).catch(() => {});
      setUnreadCount((c) => Math.max(0, c - 1));
      setNotifications((prev) => prev.map((x) => (x.id === n.id ? { ...x, is_read: true } : x)));
    }
    setNotifOpen(false);
    if (n.link) navigate(n.link);
  };

  const handleDutySelect = async (statusVal) => {
    setDutyOpen(false);
    try {
      const res = await apiRequest('/api/profile/duty-status/', {
        method: 'POST',
        body: { duty_status: statusVal },
      });
      await refreshUser();
      addToast(res.message, 'success');
    } catch (err) {
      addToast(err.message, 'error');
    }
  };

  const toggleTheme = () => {
    const next = prefs.appearance === 'dark' ? 'light' : 'dark';
    updatePrefs({ appearance: next });
  };

  const dashboardPath = isLowerOfficer
    ? '/officer/dashboard'
    : isHigherOfficer
      ? '/supervisor/dashboard'
      : isAdmin
        ? '/portal-admin/dashboard'
        : '/profile';

  const currentDuty = DUTY_OPTIONS.find((d) => d.value === (user?.duty_status || 'On Duty')) || DUTY_OPTIONS[0];

  return (
    <header className="navbar">
      <div className="navbar-inner">
        <Link to={user ? dashboardPath : '/'} className="brand">
          <span className="brand-icon">
            <ShieldIcon size={17} />
          </span>
          <span>{t('brand_title')}</span>
        </Link>

        <nav className="nav-links" aria-label="Top Navigation">
          {!user && (
            <>
              <NavLink to="/" end className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}>
                Home
              </NavLink>
              <NavLink to="/report-crime" className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}>
                Report Crime
              </NavLink>
              <NavLink to="/track-report" className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}>
                Track Report
              </NavLink>
              <NavLink to="/about" className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}>
                About
              </NavLink>
              <NavLink to="/contact" className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}>
                Contact
              </NavLink>
            </>
          )}
        </nav>

        <div className="nav-user">
          {user ? (
            <>
              <span className="rank-pill" title="Current Role and Station">
                {user.rank} · {user.state || 'HQ'}
              </span>

              {!isAdmin && (
                <div className="notif-wrap">
                  <button
                    type="button"
                    className="nav-pill-btn"
                    aria-label="Quick Duty Status"
                    onClick={() => {
                      setDutyOpen((o) => !o);
                      setLangOpen(false);
                      setNotifOpen(false);
                    }}
                  >
                    <span className={`duty-dot ${currentDuty.dotClass}`} />
                    <span>{t(currentDuty.key)}</span>
                  </button>
                  {dutyOpen && (
                    <div className="nav-mini-dropdown">
                      {DUTY_OPTIONS.map((opt) => (
                        <button
                          key={opt.value}
                          type="button"
                          className={`nav-mini-item ${currentDuty.value === opt.value ? 'active' : ''}`}
                          onClick={() => handleDutySelect(opt.value)}
                        >
                          <span className={`duty-dot ${opt.dotClass}`} />
                          <span>{t(opt.key)}</span>
                        </button>
                      ))}
                    </div>
                  )}
                </div>
              )}

              <button
                type="button"
                className="notif-btn"
                aria-label="Toggle Theme"
                title={prefs.appearance === 'dark' ? 'Switch to Light Mode' : 'Switch to Dark Mode'}
                onClick={toggleTheme}
              >
                {prefs.appearance === 'dark' ? <SunIcon size={15} /> : <MoonIcon size={15} />}
              </button>

              <div className="notif-wrap">
                <button
                  type="button"
                  className="nav-pill-btn"
                  aria-label="Quick Language Switcher"
                  onClick={() => {
                    setLangOpen((o) => !o);
                    setDutyOpen(false);
                    setNotifOpen(false);
                  }}
                >
                  {(prefs.language || 'en').toUpperCase()}
                </button>
                {langOpen && (
                  <div className="nav-mini-dropdown" style={{ minWidth: 240 }}>
                    {MYANMAR_LANGUAGES.map((lang) => (
                      <button
                        key={lang.code}
                        type="button"
                        className={`nav-mini-item ${prefs.language === lang.code ? 'active' : ''}`}
                        onClick={() => {
                          updatePrefs({ language: lang.code });
                          setLangOpen(false);
                        }}
                      >
                        {lang.label}
                      </button>
                    ))}
                  </div>
                )}
              </div>

              <div className="notif-wrap">
                <button
                  type="button"
                  className="notif-btn"
                  aria-label={t('notifications')}
                  onClick={() => {
                    setNotifOpen((o) => !o);
                    setDutyOpen(false);
                    setLangOpen(false);
                  }}
                >
                  <BellIcon size={17} />
                  {unreadCount > 0 && <span className="notif-badge">{unreadCount}</span>}
                </button>
                {notifOpen && (
                  <div className="notif-dropdown">
                    <div className="notif-dropdown-header">
                      <strong>{t('notifications')}</strong>
                      {unreadCount > 0 && (
                        <button type="button" className="btn btn-secondary btn-sm" onClick={handleMarkAllRead}>
                          {t('mark_all_read')}
                        </button>
                      )}
                    </div>
                    {notifications.length === 0 ? (
                      <div className="notif-empty">{t('no_notifications')}</div>
                    ) : (
                      notifications.map((n) => {
                        const localized = tn(n);
                        return (
                          <button
                            key={n.id}
                            type="button"
                            className={`notif-item ${n.is_read ? '' : 'unread'}`}
                            onClick={() => handleNotifClick(n)}
                          >
                            <div className="notif-title">{localized.title}</div>
                            <div className="notif-msg">{localized.message}</div>
                          </button>
                        );
                      })
                    )}
                  </div>
                )}
              </div>
            </>
          ) : (
            <Link to="/login" className="btn btn-primary btn-sm">
              Officer Login
            </Link>
          )}
        </div>
      </div>
    </header>
  );
}
