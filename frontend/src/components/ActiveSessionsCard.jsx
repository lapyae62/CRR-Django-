import { useCallback, useEffect, useState } from 'react';
import { apiRequest } from '../api/client';
import { usePreferences } from '../context/PreferencesContext';
import { useToast } from '../context/ToastContext';

export default function ActiveSessionsCard() {
  const [sessions, setSessions] = useState([]);
  const [loading, setLoading] = useState(true);
  const { formatDateTime, t } = usePreferences();
  const { addToast } = useToast();

  const loadSessions = useCallback(async () => {
    setLoading(true);
    try {
      const data = await apiRequest('/api/profile/sessions/');
      setSessions(data.sessions || []);
    } catch {
      // ignore on unmounted / test mocks
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadSessions();
  }, [loadSessions]);

  const handleTerminate = async (sessionId) => {
    try {
      const res = await apiRequest(`/api/profile/sessions/${sessionId}/terminate/`, {
        method: 'POST',
      });
      addToast(res.message, 'success');
      loadSessions();
    } catch (err) {
      addToast(err.message, 'error');
    }
  };

  const handleTerminateOthers = async () => {
    try {
      const res = await apiRequest('/api/profile/sessions/terminate-others/', {
        method: 'POST',
      });
      addToast(res.message, 'success');
      loadSessions();
    } catch (err) {
      addToast(err.message, 'error');
    }
  };

  const currentSession = sessions.find((s) => s.is_current);
  const otherSessions = sessions.filter((s) => !s.is_current);

  return (
    <div className="card" style={{ marginBottom: '1.5rem' }}>
      <div className="modal-header" style={{ marginBottom: '0.85rem' }}>
        <div>
          <h3 style={{ margin: 0 }}>{t('active_sessions')}</h3>
          <p className="muted" style={{ margin: '0.2rem 0 0', fontSize: '0.84rem' }}>
            {t('active_sessions_desc')}
          </p>
        </div>
        {otherSessions.length > 0 && (
          <button type="button" className="btn btn-danger btn-sm" onClick={handleTerminateOthers}>
            {t('terminate_others')}
          </button>
        )}
      </div>

      {loading ? (
        <p className="muted">{t('loading')}</p>
      ) : sessions.length === 0 ? (
        <p className="muted">{t('no_other_sessions')}</p>
      ) : (
        <div className="form-grid" style={{ gap: '0.65rem' }}>
          {currentSession && (
            <div className="legend-item" style={{ padding: '0.75rem 1rem', borderColor: 'var(--success)' }}>
              <div>
                <div style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
                  <strong>{currentSession.device_name}</strong>
                  <span className="badge badge-resolved">{t('current_session')}</span>
                </div>
                <div className="muted" style={{ fontSize: '0.8rem', marginTop: '0.2rem' }}>
                  {t('ip_address')}: {currentSession.ip_address} · {t('last_active')}: {formatDateTime(currentSession.last_active)}
                </div>
              </div>
            </div>
          )}

          {otherSessions.length === 0 ? (
            <p className="muted" style={{ margin: '0.25rem 0 0', fontSize: '0.84rem' }}>
              {t('no_other_sessions')}
            </p>
          ) : (
            otherSessions.map((s) => (
              <div key={s.id} className="legend-item" style={{ padding: '0.75rem 1rem' }}>
                <div>
                  <strong>{s.device_name}</strong>
                  <div className="muted" style={{ fontSize: '0.8rem', marginTop: '0.2rem' }}>
                    {t('ip_address')}: {s.ip_address} · {t('last_active')}: {formatDateTime(s.last_active)}
                  </div>
                </div>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  onClick={() => handleTerminate(s.id)}
                >
                  {t('terminate')}
                </button>
              </div>
            ))
          )}
        </div>
      )}
    </div>
  );
}
