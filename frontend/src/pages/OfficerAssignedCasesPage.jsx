import { useCallback, useEffect, useMemo, useState } from 'react';
import { apiRequest } from '../api/client';
import { usePreferences } from '../context/PreferencesContext';
import { useToast } from '../context/ToastContext';
import PaginationBar, { paginateList } from '../components/PaginationBar';
import ReportDetailModal from '../components/ReportDetailModal';

export default function OfficerAssignedCasesPage() {
  const [assigned, setAssigned] = useState([]);
  const [taken, setTaken] = useState([]);
  const [assignedPage, setAssignedPage] = useState(1);
  const [takenPage, setTakenPage] = useState(1);
  const [q, setQ] = useState('');
  const [viewingReport, setViewingReport] = useState(null);
  const [loading, setLoading] = useState(true);
  const [feedback, setFeedback] = useState({ type: '', text: '' });
  const { addToast } = useToast();
  const { t } = usePreferences();

  const loadData = useCallback(async () => {
    setLoading(true);
    const params = new URLSearchParams();
    if (q) params.set('q', q);
    try {
      const data = await apiRequest(`/api/officer/assigned-cases/?${params.toString()}`);
      setAssigned(data.assigned_cases || []);
      setTaken(data.taken_cases || []);
    } catch (err) {
      setFeedback({ type: 'error', text: err.message });
    } finally {
      setLoading(false);
    }
  }, [q]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleTakeCase = async (reportId) => {
    try {
      const res = await apiRequest('/api/officer/take-case/', {
        method: 'POST',
        body: { report_id: reportId },
      });
      setFeedback({ type: 'success', text: res.message });
      addToast(res.message, 'success');
      loadData();
    } catch (err) {
      setFeedback({ type: 'error', text: err.message });
      addToast(err.message, 'error');
    }
  };

  const { items: pagedAssigned, pagination: assignedPagination } = useMemo(
    () => paginateList(assigned, assignedPage, 10),
    [assigned, assignedPage]
  );
  const { items: pagedTaken, pagination: takenPagination } = useMemo(
    () => paginateList(taken, takenPage, 10),
    [taken, takenPage]
  );

  return (
    <div className="container">
      <div className="page-header">
        <h1>{t('nav_assigned_cases')}</h1>
      </div>

      <div className="card" style={{ marginBottom: '1rem', padding: '1rem' }}>
        <input
          type="search"
          className="form-control"
          placeholder={t('search_assigned_ph')}
          value={q}
          onChange={(e) => setQ(e.target.value)}
        />
      </div>

      {feedback.text && (
        <div className={`alert ${feedback.type === 'success' ? 'alert-success' : 'alert-error'}`}>
          {feedback.text}
        </div>
      )}

      <h3>{t('pending_acceptance')}</h3>
      <div className="table-wrap" style={{ marginBottom: '2rem' }}>
        <table>
          <thead>
            <tr>
              <th>{t('th_tracking_code')}</th>
              <th>{t('th_region')}</th>
              <th>{t('th_crime_type')}</th>
              <th>{t('th_description')}</th>
              <th>{t('th_actions')}</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr><td colSpan={5}>{t('loading')}</td></tr>
            ) : pagedAssigned.length === 0 ? (
              <tr><td colSpan={5}>{t('no_assigned_cases')}</td></tr>
            ) : (
              pagedAssigned.map((r) => (
                <tr key={r.id}>
                  <td><code>{r.tracking_code || `#${r.id}`}</code></td>
                  <td>{r.regionname}</td>
                  <td>{r.crimetype}</td>
                  <td>{r.description}</td>
                  <td className="actions-row">
                    <button type="button" className="btn btn-secondary btn-sm" onClick={() => setViewingReport(r)}>
                      {t('view')}
                    </button>
                    <button type="button" className="btn btn-success btn-sm" onClick={() => handleTakeCase(r.id)}>
                      {t('take_case')}
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
      <PaginationBar pagination={assignedPagination} onPageChange={setAssignedPage} />

      <h3>{t('previously_taken')}</h3>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{t('th_tracking_code')}</th>
              <th>{t('th_region')}</th>
              <th>{t('th_crime_type')}</th>
              <th>{t('th_description')}</th>
              <th>{t('th_status')}</th>
              <th>{t('th_details')}</th>
            </tr>
          </thead>
          <tbody>
            {pagedTaken.length === 0 ? (
              <tr><td colSpan={6}>{t('no_taken_cases')}</td></tr>
            ) : (
              pagedTaken.map((r) => (
                <tr key={r.id}>
                  <td><code>{r.tracking_code || `#${r.id}`}</code></td>
                  <td>{r.regionname}</td>
                  <td>{r.crimetype}</td>
                  <td>{r.description}</td>
                  <td><span className={`badge badge-${r.status.toLowerCase()}`}>{t(r.status)}</span></td>
                  <td>
                    <button type="button" className="btn btn-secondary btn-sm" onClick={() => setViewingReport(r)}>
                      {t('view')}
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
      <PaginationBar pagination={takenPagination} onPageChange={setTakenPage} />

      <ReportDetailModal report={viewingReport} onClose={() => setViewingReport(null)} />
    </div>
  );
}
