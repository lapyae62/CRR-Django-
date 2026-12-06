import { useCallback, useEffect, useRef, useState } from 'react';
import { apiRequest } from '../api/client';
import { usePreferences } from '../context/PreferencesContext';
import PaginationBar from '../components/PaginationBar';
import ReportDetailModal from '../components/ReportDetailModal';
import { CRIME_TYPES } from '../constants/regions';

const STATUS_FILTERS = ['', 'Pending', 'Assigned', 'Taken', 'Resolved'];

export default function OfficerRegionalReportsPage() {
  const { formatDateTime, t } = usePreferences();
  const [reports, setReports] = useState([]);
  const [pagination, setPagination] = useState(null);
  const [page, setPage] = useState(1);
  const [q, setQ] = useState('');
  const [crimeType, setCrimeType] = useState('');
  const [status, setStatus] = useState('');
  const [selectedReport, setSelectedReport] = useState(null);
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

  const loadReports = useCallback(async (targetPage = page) => {
    setLoading(true);
    const params = new URLSearchParams({ page: String(targetPage) });
    if (q) params.set('q', q);
    if (crimeType) params.set('crime_type', crimeType);
    if (status) params.set('status', status);

    try {
      const data = await apiRequest(`/api/officer/regional-reports/?${params.toString()}`);
      setReports(data.reports || []);
      setPagination(data.pagination || null);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [page, q, crimeType, status]);

  useEffect(() => {
    loadReports(page);
  }, [page, loadReports]);

  return (
    <div className="container">
      <div className="page-header">
        <h1>{t('nav_regional_reports')}</h1>
      </div>

      <div className="card" style={{ marginBottom: '1rem', padding: '1rem' }}>
        <div className="actions-row" style={{ marginBottom: '0.75rem' }}>
          <div className="search-wrap">
            <input
              ref={searchRef}
              type="search"
              className="form-control"
              placeholder={t('search_reports_ph')}
              value={q}
              onChange={(e) => { setQ(e.target.value); setPage(1); }}
            />
            <span className="search-kbd">Ctrl + /</span>
          </div>
          <select className="form-control" value={crimeType} onChange={(e) => { setCrimeType(e.target.value); setPage(1); }}>
            <option value="">{t('all_crime_types')}</option>
            {CRIME_TYPES.map((c) => <option key={c} value={c}>{c}</option>)}
          </select>
        </div>

        <div className="filter-pills" role="group" aria-label="Status Filter">
          {STATUS_FILTERS.map((s) => (
            <button
              key={s || 'all'}
              type="button"
              className={`filter-pill ${status === s ? 'active' : ''}`}
              onClick={() => { setStatus(s); setPage(1); }}
            >
              {s ? t(s) : t('all_statuses')}
            </button>
          ))}
        </div>
      </div>

      {error && <div className="alert alert-error">{error}</div>}

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{t('th_tracking')}</th>
              <th>{t('th_crime_type')}</th>
              <th>{t('th_description')}</th>
              <th>{t('th_report_date')}</th>
              <th>{t('th_status')}</th>
              <th>{t('th_details')}</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr><td colSpan={6}>{t('loading_reports')}</td></tr>
            ) : reports.length === 0 ? (
              <tr><td colSpan={6}>{t('no_reports_region')}</td></tr>
            ) : (
              reports.map((r) => (
                <tr key={r.id}>
                  <td><code>{r.tracking_code || `#${r.id}`}</code></td>
                  <td>{r.crimetype}</td>
                  <td>{r.description}</td>
                  <td>{formatDateTime(r.reportdate)}</td>
                  <td><span className={`badge badge-${r.status.toLowerCase()}`}>{t(r.status)}</span></td>
                  <td>
                    <button type="button" className="btn btn-secondary btn-sm" onClick={() => setSelectedReport(r)}>
                      {t('view')}
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
      <PaginationBar pagination={pagination} onPageChange={setPage} />
      <ReportDetailModal report={selectedReport} onClose={() => setSelectedReport(null)} />
    </div>
  );
}
