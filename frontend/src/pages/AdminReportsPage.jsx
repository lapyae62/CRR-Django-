import { useCallback, useEffect, useState } from 'react';
import { apiRequest } from '../api/client';
import { usePreferences } from '../context/PreferencesContext';
import PaginationBar from '../components/PaginationBar';
import ReportDetailModal from '../components/ReportDetailModal';
import { CRIME_TYPES, REGIONS } from '../constants/regions';

export default function AdminReportsPage() {
  const { formatDateTime, t } = usePreferences();
  const [reports, setReports] = useState([]);
  const [pagination, setPagination] = useState(null);
  const [page, setPage] = useState(1);
  const [q, setQ] = useState('');
  const [region, setRegion] = useState('');
  const [crimeType, setCrimeType] = useState('');
  const [status, setStatus] = useState('');
  const [selectedReport, setSelectedReport] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadReports = useCallback(async (targetPage = page) => {
    setLoading(true);
    const params = new URLSearchParams({ page: String(targetPage) });
    if (q) params.set('q', q);
    if (region) params.set('region', region);
    if (crimeType) params.set('crime_type', crimeType);
    if (status) params.set('status', status);

    try {
      const data = await apiRequest(`/api/admin/reports/?${params.toString()}`);
      setReports(data.reports || []);
      setPagination(data.pagination || null);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [page, q, region, crimeType, status]);

  useEffect(() => {
    loadReports(page);
  }, [page, loadReports]);

  return (
    <div className="container">
      <div className="page-header">
        <h1>{t('nav_all_reports')}</h1>
        <a href="/api/admin/reports/export/" className="btn btn-secondary btn-sm" download>
          {t('export_csv')}
        </a>
      </div>

      <div className="card" style={{ marginBottom: '1rem', padding: '1rem' }}>
        <div className="actions-row">
          <input
            type="search"
            className="form-control"
            placeholder={t('search_reports_ph')}
            value={q}
            onChange={(e) => { setQ(e.target.value); setPage(1); }}
            style={{ flex: '1 1 220px' }}
          />
          <select className="form-control" value={region} onChange={(e) => { setRegion(e.target.value); setPage(1); }}>
            <option value="">{t('all_regions')}</option>
            {REGIONS.map((r) => <option key={r} value={r}>{r}</option>)}
          </select>
          <select className="form-control" value={crimeType} onChange={(e) => { setCrimeType(e.target.value); setPage(1); }}>
            <option value="">{t('all_crime_types')}</option>
            {CRIME_TYPES.map((c) => <option key={c} value={c}>{c}</option>)}
          </select>
          <select className="form-control" value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }}>
            <option value="">{t('all_statuses')}</option>
            {['Pending', 'Assigned', 'Taken', 'Resolved'].map((s) => <option key={s} value={s}>{t(s)}</option>)}
          </select>
        </div>
      </div>

      {error && <div className="alert alert-error">{error}</div>}

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{t('th_id')}</th>
              <th>{t('th_region')}</th>
              <th>{t('th_crime_type')}</th>
              <th>{t('th_report_date')}</th>
              <th>{t('th_description')}</th>
              <th>Officer</th>
              <th>{t('th_status')}</th>
              <th>{t('th_details')}</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr><td colSpan={8}>{t('loading_reports')}</td></tr>
            ) : reports.length === 0 ? (
              <tr><td colSpan={8}>{t('no_reports_region')}</td></tr>
            ) : (
              reports.map((r) => (
                <tr key={r.id}>
                  <td>#{r.id}</td>
                  <td>{r.regionname}</td>
                  <td>{r.crimetype}</td>
                  <td>{formatDateTime(r.reportdate)}</td>
                  <td>{r.description}</td>
                  <td>{r.assignedpolice_username || 'Unassigned'}</td>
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
