import { useState } from 'react';
import { usePreferences } from '../context/PreferencesContext';

export default function ReportDetailModal({ report, onClose }) {
  const [tab, setTab] = useState('summary');
  const { formatDateTime, t } = usePreferences();

  if (!report) return null;

  const images = report.images || [];
  const videos = report.videos || [];
  const notes = report.notes || [];
  const statusLower = (report.status || '').toLowerCase();

  return (
    <div className="modal-backdrop">
      <div className="modal" style={{ maxWidth: 720 }}>
        <div className="modal-header">
          <div>
            <h3 style={{ display: 'flex', alignItems: 'center', gap: '0.5rem', flexWrap: 'wrap' }}>
              <span>{report.tracking_code ? `${report.tracking_code}` : `Report #${report.id}`}</span>
              <span>— {report.crimetype}</span>
              <span className={`badge badge-${statusLower}`}>{report.status}</span>
            </h3>
          </div>
          <button type="button" className="btn btn-secondary btn-sm" onClick={onClose}>
            {t('close')}
          </button>
        </div>

        <div className="counter-chips">
          <span className="counter-chip">Region: {report.regionname || '—'}</span>
          <span className="counter-chip">Images: {images.length}</span>
          <span className="counter-chip">Videos: {videos.length}</span>
          {notes.length > 0 && <span className="counter-chip">Notes: {notes.length}</span>}
        </div>

        <div className="tabs-bar" style={{ marginBottom: '1rem' }}>
          <button
            type="button"
            className={`tab-btn ${tab === 'summary' ? 'active' : ''}`}
            onClick={() => setTab('summary')}
          >
            Summary
          </button>
          <button
            type="button"
            className={`tab-btn ${tab === 'evidence' ? 'active' : ''}`}
            onClick={() => setTab('evidence')}
          >
            Evidence ({images.length + videos.length})
          </button>
          <button
            type="button"
            className={`tab-btn ${tab === 'timeline' ? 'active' : ''}`}
            onClick={() => setTab('timeline')}
          >
            Timeline {notes.length > 0 ? `& Notes (${notes.length})` : ''}
          </button>
        </div>

        {tab === 'summary' && (
          <div className="form-grid">
            <div className="grid-2">
              <div className="legend-item">
                <span className="muted">Reported</span>
                <strong>{formatDateTime(report.reportdate)}</strong>
              </div>
              <div className="legend-item">
                <span className="muted">Assigned Officer</span>
                <strong>{report.assignedpolice_username || 'Unassigned'}</strong>
              </div>
              {report.assigned_by_username && (
                <div className="legend-item">
                  <span className="muted">Assigned By</span>
                  <strong>{report.assigned_by_username}</strong>
                </div>
              )}
            </div>

            <div className="card" style={{ padding: '1rem', background: 'var(--surface-alt)' }}>
              <div className="kpi-label" style={{ marginBottom: '0.4rem' }}>Incident / Case Description</div>
              <p style={{ margin: 0 }}>{report.description || 'No description provided.'}</p>
            </div>
          </div>
        )}

        {tab === 'evidence' && (
          <div>
            {images.length > 0 && (
              <div style={{ marginBottom: '1rem' }}>
                <strong>Image Evidence ({images.length})</strong>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(160px, 1fr))', gap: '0.75rem', marginTop: '0.5rem' }}>
                  {images.map((url, idx) => (
                    <a key={idx} href={url} target="_blank" rel="noreferrer">
                      <img
                        src={url}
                        alt={`Evidence ${idx + 1}`}
                        style={{ width: '100%', height: 120, objectFit: 'cover', borderRadius: 8, border: '1px solid var(--border)' }}
                      />
                    </a>
                  ))}
                </div>
              </div>
            )}

            {videos.length > 0 && (
              <div>
                <strong>Video Evidence ({videos.length})</strong>
                <div className="form-grid" style={{ marginTop: '0.5rem' }}>
                  {videos.map((url, idx) => (
                    <video key={idx} src={url} controls style={{ width: '100%', borderRadius: 8, maxHeight: 260 }} />
                  ))}
                </div>
              </div>
            )}

            {!images.length && !videos.length && (
              <p className="muted">No evidence files attached to this report.</p>
            )}
          </div>
        )}

        {tab === 'timeline' && (
          <div className="form-grid">
            <div className="timeline-steps" style={{ margin: 0 }}>
              <div className="timeline-step done">
                <div className="timeline-step-num">Step 1</div>
                <div className="timeline-step-title">Filed</div>
              </div>
              <div className={`timeline-step ${report.assignedpolice_username ? 'done' : 'current'}`}>
                <div className="timeline-step-num">Step 2</div>
                <div className="timeline-step-title">Assigned</div>
              </div>
              <div className={`timeline-step ${['taken', 'resolved'].includes(statusLower) ? 'done' : ''}`}>
                <div className="timeline-step-num">Step 3</div>
                <div className="timeline-step-title">Investigating</div>
              </div>
              <div className={`timeline-step ${statusLower === 'resolved' ? 'done' : ''}`}>
                <div className="timeline-step-num">Step 4</div>
                <div className="timeline-step-title">Resolved</div>
              </div>
            </div>

            {notes.length > 0 && (
              <div className="card" style={{ padding: '1rem', background: 'var(--surface-alt)' }}>
                <h4 style={{ margin: '0 0 0.5rem' }}>Investigation Notes</h4>
                <ul style={{ paddingLeft: '1.1rem', margin: 0, fontSize: '0.88rem' }}>
                  {notes.map((n) => (
                    <li key={n.id} style={{ marginBottom: '0.35rem' }}>
                      <strong>{n.author}</strong> ({formatDateTime(n.created_at)}): {n.note}
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
