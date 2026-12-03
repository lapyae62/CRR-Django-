import { useCallback, useEffect, useState } from 'react';
import { apiRequest } from '../api/client';
import PaginationBar from '../components/PaginationBar';
import ReportDetailModal from '../components/ReportDetailModal';
import { CRIME_TYPES } from '../constants/regions';

export default function OfficerRegionalReportsPage() {
  const [reports, setReports] = useState([]);
  const [pagination, setPagination] = useState(null);
  const [page, setPage] = useState(1);
  const [q, setQ] = useState('');
  const [crimeType, setCrimeType] = useState('');
  const [status, setStatus] = useState('');
  const [selectedReport, setSelectedReport] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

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
        <h1>Regional Crime Reports</h1>
      </div>

      <div className="card" style={{ marginBottom: '1rem', padding: '1rem' }}>
        <div className="actions-row">
          <input
            type="search"
            className="form-control"
            placeholder="Search description..."
            value={q}
            onChange={(e) => { setQ(e.target.value); setPage(1); }}
            style={{ flex: '1 1 220px' }}
          />
          <select className="form-control" value={crimeType} onChange={(e) => { setCrimeType(e.target.value); setPage(1); }}>
            <option value="">All Crime Types</option>
            {CRIME_TYPES.map((c) => <option key={c} value={c}>{c}</option>)}
          </select>
          <select className="form-control" value={status} onChange={(e) => { setStatus(e.target.value); setPage(1); }}>
            <option value="">All Statuses</option>
            {['Pending', 'Assigned', 'Taken', 'Resolved'].map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </div>
      </div>

      {error && <div className="alert alert-error">{error}</div>}

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>Crime Type</th>
              <th>Description</th>
              <th>Report Date</th>
              <th>Status</th>
              <th>Details</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr><td colSpan={6}>Loading reports...</td></tr>
            ) : reports.length === 0 ? (
              <tr><td colSpan={6}>No reports found in your region.</td></tr>
            ) : (
              reports.map((r) => (
                <tr key={r.id}>
                  <td>#{r.id}</td>
                  <td>{r.crimetype}</td>
                  <td>{r.description}</td>
                  <td>{r.reportdate ? new Date(r.reportdate).toLocaleString() : '—'}</td>
                  <td><span className={`badge badge-${r.status.toLowerCase()}`}>{r.status}</span></td>
                  <td>
                    <button type="button" className="btn btn-secondary btn-sm" onClick={() => setSelectedReport(r)}>
                      View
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
