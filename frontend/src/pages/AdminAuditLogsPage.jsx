import { useCallback, useEffect, useRef, useState } from 'react';
import { apiRequest } from '../api/client';
import { usePreferences } from '../context/PreferencesContext';
import PaginationBar from '../components/PaginationBar';

const LOG_CATEGORIES = [
  { key: '', labelKey: 'All' },
  { key: 'auth', labelKey: 'cat_auth' },
  { key: 'cases', labelKey: 'cat_cases' },
  { key: 'requests', labelKey: 'cat_requests' },
  { key: 'users', labelKey: 'cat_users' },
];

export default function AdminAuditLogsPage() {
  const { formatDateTime, t } = usePreferences();
  const [logs, setLogs] = useState([]);
  const [pagination, setPagination] = useState(null);
  const [page, setPage] = useState(1);
  const [q, setQ] = useState('');
  const [category, setCategory] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const searchRef = useRef(null);

  useEffect(() => {
    const onKeyDown = (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key === '/') {
        e.preventDefault();
        searchRef.current?.focus();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const loadLogs = useCallback((targetPage = page) => {
    setLoading(true);
    const params = new URLSearchParams({ page: String(targetPage) });
    if (q) params.set('q', q);
    if (category) params.set('category', category);
    apiRequest(`/api/admin/audit-logs/?${params.toString()}`)
      .then((data) => {
        setLogs(data.logs || []);
        setPagination(data.pagination || null);
      })
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false));
  }, [page, q, category]);

  useEffect(() => {
    loadLogs(page);
  }, [page, loadLogs]);

  return (
    <div className="container">
      <div className="page-header">
        <h1>{t('nav_audit_logs')}</h1>
        <a href="/api/admin/audit-logs/export/" className="btn btn-secondary btn-sm" download>
          {t('export_csv')}
        </a>
      </div>

      <div className="card" style={{ marginBottom: '1rem', padding: '1rem' }}>
        <div className="search-wrap" style={{ marginBottom: '0.75rem' }}>
          <input
            ref={searchRef}
            type="search"
            className="form-control"
            placeholder={t('search_audit_ph')}
            value={q}
            onChange={(e) => { setQ(e.target.value); setPage(1); }}
          />
          <span className="search-kbd">Ctrl + /</span>
        </div>
        <div className="filter-pills" role="group" aria-label="Audit Category Filter">
          {LOG_CATEGORIES.map((c) => (
            <button
              key={c.key || 'all'}
              type="button"
              className={`filter-pill ${category === c.key ? 'active' : ''}`}
              onClick={() => { setCategory(c.key); setPage(1); }}
            >
              {t(c.labelKey)}
            </button>
          ))}
        </div>
      </div>

      {error && <div className="alert alert-error">{error}</div>}

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{t('th_timestamp')}</th>
              <th>{t('th_actor')}</th>
              <th>{t('th_action')}</th>
              <th>{t('th_target')}</th>
              <th>{t('th_details')}</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr><td colSpan={5}>{t('loading_audit_logs')}</td></tr>
            ) : logs.length === 0 ? (
              <tr><td colSpan={5}>{t('no_audit_logs')}</td></tr>
            ) : (
              logs.map((log) => (
                <tr key={log.id}>
                  <td>{formatDateTime(log.created_at)}</td>
                  <td>{log.actor}</td>
                  <td><code>{log.action}</code></td>
                  <td>{log.target_type ? `${log.target_type}${log.target_id ? ` #${log.target_id}` : ''}` : '—'}</td>
                  <td>{log.details || '—'}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
      <PaginationBar pagination={pagination} onPageChange={setPage} />
    </div>
  );
}
