export default function ReportDetailModal({ report, onClose }) {
  if (!report) return null;

  return (
    <div className="modal-backdrop">
      <div className="modal" style={{ maxWidth: 680 }}>
        <div className="modal-header">
          <h3>Report #{report.id} — {report.crimetype}</h3>
          <button type="button" className="btn btn-secondary btn-sm" onClick={onClose}>
            Close
          </button>
        </div>

        <div className="form-grid" style={{ marginBottom: '1rem' }}>
          <div><strong>Region:</strong> {report.regionname}</div>
          <div><strong>Status:</strong> <span className={`badge badge-${(report.status || '').toLowerCase()}`}>{report.status}</span></div>
          <div><strong>Reported:</strong> {report.reportdate ? new Date(report.reportdate).toLocaleString() : '—'}</div>
          <div><strong>Assigned Officer:</strong> {report.assignedpolice_username || 'Unassigned'}</div>
          {report.assigned_by_username && (
            <div><strong>Assigned By:</strong> {report.assigned_by_username}</div>
          )}
          <div>
            <strong>Description:</strong>
            <p style={{ margin: '0.25rem 0 0' }}>{report.description}</p>
          </div>
        </div>

        {report.images?.length > 0 && (
          <div style={{ marginBottom: '1rem' }}>
            <strong>Image Evidence ({report.images.length})</strong>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fill, minmax(160px, 1fr))', gap: '0.75rem', marginTop: '0.5rem' }}>
              {report.images.map((url, idx) => (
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

        {report.videos?.length > 0 && (
          <div>
            <strong>Video Evidence ({report.videos.length})</strong>
            <div className="form-grid" style={{ marginTop: '0.5rem' }}>
              {report.videos.map((url, idx) => (
                <video key={idx} src={url} controls style={{ width: '100%', borderRadius: 8, maxHeight: 260 }} />
              ))}
            </div>
          </div>
        )}

        {(!report.images?.length && !report.videos?.length) && (
          <p className="muted">No evidence files attached to this report.</p>
        )}
      </div>
    </div>
  );
}
