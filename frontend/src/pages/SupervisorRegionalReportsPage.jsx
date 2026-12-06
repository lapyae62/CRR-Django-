import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { apiRequest } from '../api/client';
import { usePreferences } from '../context/PreferencesContext';
import PaginationBar from '../components/PaginationBar';
import ReportDetailModal from '../components/ReportDetailModal';
import { CRIME_TYPES } from '../constants/regions';

export default function SupervisorRegionalReportsPage() {
  const { formatDateTime, t } = usePreferences();
  const [reports, setReports] = useState([]);
  const [pagination, setPagination] = useState(null);
  const [page, setPage] = useState(1);
  const [officers, setOfficers] = useState([]);
  const [q, setQ] = useState('');
  const [crimeType, setCrimeType] = useState('');
  const [selectedReport, setSelectedReport] = useState(null);
  const [viewingReport, setViewingReport] = useState(null);
  const [selectedOfficerId, setSelectedOfficerId] = useState('');
  const [loading, setLoading] = useState(true);
  const [feedback, setFeedback] = useState({ type: '', text: '' });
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

  const loadData = useCallback(async (targetPage = page) => {
    setLoading(true);
    try {
      const data = await apiRequest(`/api/supervisor/regional-reports/?page=${targetPage}`);
      setReports(data.reports || []);
      setOfficers(data.officers || []);
      setPagination(data.pagination || null);
    } catch (err) {
      setFeedback({ type: 'error', text: err.message });
    } finally {
      setLoading(false);
    }
  }, [page]);

  useEffect(() => {
    loadData(page);
  }, [page, loadData]);

  const filteredReports = useMemo(() => {
    return reports.filter((r) => {
      if (crimeType && r.crimetype !== crimeType) return false;
      if (q.trim()) {
        const needle = q.trim().toLowerCase();
        const hay = `${r.tracking_code || ''} ${r.crimetype || ''} ${r.description || ''}`.toLowerCase();
        if (!hay.includes(needle)) return false;
      }
      return true;
    });
  }, [reports, q, crimeType]);

  const handleAssign = async (e) => {
    e.preventDefault();
    try {
      const res = await apiRequest('/api/supervisor/assign-case/', {
        method: 'POST',
        body: { report_id: selectedReport.id, officer_id: selectedOfficerId },
      });
      setFeedback({ type: 'success', text: res.message });
      setSelectedReport(null);
      setSelectedOfficerId('');
      loadData();
    } catch (err) {
      setFeedback({ type: 'error', text: err.message });
    }
  };

  return (
    <div className="container">
      <div className="page-header">
        <h1>Unassigned Regional Reports</h1>
        <span className="rank-pill">{filteredReports.length} Pending Triage</span>
      </div>

      <div className="card" style={{ marginBottom: '1rem', padding: '1rem' }}>
        <div className="actions-row">
          <div className="search-wrap">
            <input
              ref={searchRef}
              type="search"
              className="form-control"
              placeholder="Search tracking code or description..."
              value={q}
              onChange={(e) => setQ(e.target.value)}
            />
            <span className="search-kbd">Ctrl + /</span>
          </div>
          <select className="form-control" value={crimeType} onChange={(e) => setCrimeType(e.target.value)}>
            <option value="">All Crime Types</option>
            {CRIME_TYPES.map((c) => <option key={c} value={c}>{c}</option>)}
          </select>
        </div>
      </div>

      {feedback.text && (
        <div className={`alert ${feedback.type === 'success' ? 'alert-success' : 'alert-error'}`}>
          {feedback.text}
        </div>
      )}

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Tracking</th>
              <th>Crime Type</th>
              <th>Date</th>
              <th>Description</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr><td colSpan={5}>Loading reports...</td></tr>
            ) : filteredReports.length === 0 ? (
              <tr><td colSpan={5}>No unassigned reports match your filter.</td></tr>
            ) : (
              filteredReports.map((r) => (
                <tr key={r.id}>
                  <td><code>{r.tracking_code || `#${r.id}`}</code></td>
                  <td>{r.crimetype}</td>
                  <td>{formatDateTime(r.reportdate)}</td>
                  <td>{r.description}</td>
                  <td className="actions-row">
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() => setViewingReport(r)}
                    >
                      {t('inspect')}
                    </button>
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      onClick={() => {
                        setSelectedReport(r);
                        const firstAvailable = officers.find((o) => o.duty_status !== 'Off Duty');
                        setSelectedOfficerId(firstAvailable ? String(firstAvailable.id) : '');
                      }}
                    >
                      Assign Officer
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
      <PaginationBar pagination={pagination} onPageChange={setPage} />

      {selectedReport && (
        <div className="modal-backdrop">
          <div className="modal">
            <div className="modal-header">
              <h3>Assign Report #{selectedReport.id}</h3>
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => setSelectedReport(null)}>
                Close
              </button>
            </div>
            <form onSubmit={handleAssign} className="form-grid">
              <div className="form-group">
                <label>Select Eligible Officer</label>
                <select
                  className="form-control"
                  value={selectedOfficerId}
                  onChange={(e) => setSelectedOfficerId(e.target.value)}
                  required
                >
                  {officers.length === 0 ? (
                    <option value="">No eligible officers in your station</option>
                  ) : (
                    officers.map((o) => (
                      <option key={o.id} value={o.id} disabled={o.duty_status === 'Off Duty'}>
                        {o.username} ({o.rank}) — {o.duty_status || 'On Duty'} · {o.active_cases_count ?? 0} active
                      </option>
                    ))
                  )}
                </select>
              </div>
              <button type="submit" className="btn btn-primary" disabled={officers.length === 0}>
                Confirm Assignment
              </button>
            </form>
          </div>
        </div>
      )}
      <ReportDetailModal report={viewingReport} onClose={() => setViewingReport(null)} />
    </div>
  );
}
