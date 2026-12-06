import { useEffect, useState } from 'react';
import { apiRequest } from '../api/client';
import { CRIME_TYPES, REGIONS } from '../constants/regions';

export default function ReportCrimePage() {
  const [region, setRegion] = useState('');
  const [crimeType, setCrimeType] = useState('');
  const [description, setDescription] = useState('');
  const [files, setFiles] = useState([]);
  const [previews, setPreviews] = useState([]);
  const [status, setStatus] = useState({ type: '', text: '', trackingCode: '', warnings: [] });
  const [copied, setCopied] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    const next = files
      .filter((f) => f.type?.startsWith('image/'))
      .map((f) => ({ name: f.name, url: window.URL.createObjectURL(f) }));
    setPreviews(next);
    return () => {
      next.forEach((p) => window.URL.revokeObjectURL(p.url));
    };
  }, [files]);

  const handleCopyCode = async () => {
    if (!status.trackingCode || !window.navigator?.clipboard) return;
    await window.navigator.clipboard.writeText(status.trackingCode).catch(() => {});
    setCopied(true);
    window.setTimeout(() => setCopied(false), 2000);
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setSubmitting(true);
    setStatus({ type: '', text: '', trackingCode: '', warnings: [] });
    setCopied(false);

    const formData = new FormData();
    formData.append('region', region);
    formData.append('crime_type', crimeType);
    formData.append('description', description);
    for (const file of files) {
      formData.append('evidence_files', file);
    }

    try {
      const res = await apiRequest('/api/reports/', {
        method: 'POST',
        body: formData,
      });
      setStatus({
        type: 'success',
        text: `${res.message} (${res.uploaded_count} file(s) uploaded.)`,
        trackingCode: res.report?.tracking_code || '',
        warnings: res.warnings || [],
      });
      setRegion('');
      setCrimeType('');
      setDescription('');
      setFiles([]);
      e.target.reset();
    } catch (err) {
      setStatus({ type: 'error', text: err.message, trackingCode: '', warnings: [] });
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="container">
      <div className="card" style={{ maxWidth: 740, margin: '0 auto' }}>
        <h1>Report a Crime</h1>
        <p className="muted">
          Submit incident details and optional image/video evidence (.jpg, .png, .mp4, .mov, .avi;
          max 20 MB/file, 50 MB total).
        </p>

        {status.text && (
          <div className={`alert ${status.type === 'success' ? 'alert-success' : 'alert-error'}`}>
            <div>{status.text}</div>
            {status.trackingCode && (
              <div className="actions-row" style={{ marginTop: '0.6rem', alignItems: 'center' }}>
                <span>Tracking Code: <code>{status.trackingCode}</code></span>
                <button type="button" className="btn btn-secondary btn-sm" onClick={handleCopyCode}>
                  {copied ? 'Copied!' : 'Copy Code'}
                </button>
              </div>
            )}
          </div>
        )}

        {status.warnings.length > 0 && (
          <div className="alert alert-warning">
            <strong>Skipped files:</strong>
            <ul style={{ margin: '0.4rem 0 0 1.2rem' }}>
              {status.warnings.map((w, idx) => (
                <li key={idx}>{w}</li>
              ))}
            </ul>
          </div>
        )}

        <form onSubmit={handleSubmit} className="form-grid">
          <div className="form-group">
            <label>Quick Category</label>
            <div className="crime-pill-grid">
              {CRIME_TYPES.map((c) => (
                <button
                  key={c}
                  type="button"
                  className={`crime-pill ${crimeType === c ? 'active' : ''}`}
                  onClick={() => setCrimeType(c)}
                >
                  {c}
                </button>
              ))}
            </div>
          </div>

          <div className="grid-3" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))' }}>
            <div className="form-group">
              <label htmlFor="report-region">Region</label>
              <select
                id="report-region"
                className="form-control"
                value={region}
                onChange={(e) => setRegion(e.target.value)}
                required
              >
                <option value="">Select Region</option>
                {REGIONS.map((r) => (
                  <option key={r} value={r}>
                    {r}
                  </option>
                ))}
              </select>
            </div>

            <div className="form-group">
              <label htmlFor="report-type">Crime Type</label>
              <select
                id="report-type"
                className="form-control"
                value={crimeType}
                onChange={(e) => setCrimeType(e.target.value)}
                required
              >
                <option value="">Select Crime Type</option>
                {CRIME_TYPES.map((c) => (
                  <option key={c} value={c}>
                    {c}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="form-group">
            <label htmlFor="report-desc">Description</label>
            <textarea
              id="report-desc"
              rows={4}
              className="form-control"
              placeholder="Describe the incident, time, location, and any involved individuals..."
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              required
            />
          </div>

          <div className="form-group">
            <label htmlFor="report-files">Upload Evidence (Images &amp; Videos)</label>
            <div className="upload-zone">
              <input
                id="report-files"
                type="file"
                className="form-control"
                multiple
                accept="image/*,video/*"
                onChange={(e) => setFiles(Array.from(e.target.files || []))}
              />
              {previews.length > 0 && (
                <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap', marginTop: '0.75rem' }}>
                  {previews.map((p) => (
                    <img
                      key={p.url}
                      src={p.url}
                      alt={p.name}
                      style={{ width: 64, height: 64, objectFit: 'cover', borderRadius: 6, border: '1px solid var(--border)' }}
                    />
                  ))}
                </div>
              )}
              {files.length > 0 && (
                <div className="file-chip-list">
                  {files.map((f, idx) => (
                    <span key={idx} className="file-chip">
                      {f.name} ({(f.size / (1024 * 1024)).toFixed(2)} MB)
                    </span>
                  ))}
                </div>
              )}
            </div>
          </div>

          <button type="submit" className="btn btn-primary" disabled={submitting}>
            {submitting ? 'Submitting...' : 'Submit Report'}
          </button>
        </form>
      </div>
    </div>
  );
}
