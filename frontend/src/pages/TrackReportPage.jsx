import { useState } from 'react';
import { apiRequest } from '../api/client';
import { usePreferences } from '../context/PreferencesContext';

const PROGRESS_STEPS = [
  { key: 'Pending', labelKey: 'step_submitted', desc: 'Report logged in system' },
  { key: 'Assigned', labelKey: 'step_assigned', desc: 'Routed to an officer' },
  { key: 'Taken', labelKey: 'step_investigating', desc: 'Active case review' },
  { key: 'Resolved', labelKey: 'step_resolved', desc: 'Case closed / confirmed' },
];

function getStepIndex(status) {
  const idx = PROGRESS_STEPS.findIndex((s) => s.key.toLowerCase() === (status || '').toLowerCase());
  return idx >= 0 ? idx : 0;
}

export default function TrackReportPage() {
  const [code, setCode] = useState('');
  const [report, setReport] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const { formatDateTime, t } = usePreferences();

  const handleLookup = async (e) => {
    e.preventDefault();
    if (!code.trim()) return;
    setLoading(true);
    setError('');
    setReport(null);
    try {
      const data = await apiRequest(`/api/reports/track/${encodeURIComponent(code.trim())}/`);
      setReport(data.report);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const currentIdx = report ? getStepIndex(report.status) : -1;

  return (
    <div className="container">
      <div className="card" style={{ maxWidth: 680, margin: '1rem auto' }}>
        <h1>{t('track_title')}</h1>
        <p className="muted">{t('track_subtitle')}</p>

        <form onSubmit={handleLookup} className="actions-row" style={{ marginBottom: '1rem' }}>
          <input
            type="text"
            className="form-control"
            placeholder="Enter tracking code (CRR-...)"
            value={code}
            onChange={(e) => setCode(e.target.value)}
            style={{ flex: '1 1 240px' }}
            required
          />
          <button type="submit" className="btn btn-primary" disabled={loading}>
            {loading ? t('searching') : t('check_status')}
          </button>
        </form>

        {error && <div className="alert alert-error">{error}</div>}

        {report && (
          <>
            <div className="timeline-steps" aria-label="Report Progress">
              {PROGRESS_STEPS.map((step, idx) => {
                const stateClass = idx < currentIdx || (idx === 3 && currentIdx === 3)
                  ? 'done'
                  : idx === currentIdx
                    ? 'current'
                    : '';
                return (
                  <div key={step.key} className={`timeline-step ${stateClass}`}>
                    <div className="timeline-step-num">Step {idx + 1}</div>
                    <div className="timeline-step-title">{t(step.labelKey)}</div>
                    <div className="muted" style={{ fontSize: '0.75rem' }}>{step.desc}</div>
                  </div>
                );
              })}
            </div>

            <div className="table-wrap">
              <table>
                <tbody>
                  <tr><th>Tracking Code</th><td><code>{report.tracking_code}</code></td></tr>
                  <tr><th>Region</th><td>{report.regionname}</td></tr>
                  <tr><th>Crime Type</th><td>{report.crimetype}</td></tr>
                  <tr>
                    <th>Status</th>
                    <td>
                      <span className={`badge badge-${(report.status || '').toLowerCase()}`}>
                        {t(report.status)}
                      </span>
                    </td>
                  </tr>
                  <tr><th>Submitted</th><td>{formatDateTime(report.reportdate)}</td></tr>
                  <tr><th>Case Assigned Date</th><td>{report.casedate ? formatDateTime(report.casedate) : 'Pending assignment'}</td></tr>
                </tbody>
              </table>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
