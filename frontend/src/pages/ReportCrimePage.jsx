import { useState } from 'react';
import { apiRequest } from '../api/client';
import { CRIME_TYPES, REGIONS } from '../constants/regions';

export default function ReportCrimePage() {
  const [region, setRegion] = useState('');
  const [crimeType, setCrimeType] = useState('');
  const [description, setDescription] = useState('');
  const [files, setFiles] = useState([]);
  const [status, setStatus] = useState({ type: '', text: '', warnings: [] });
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setSubmitting(true);
    setStatus({ type: '', text: '', warnings: [] });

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
        warnings: res.warnings || [],
      });
      setRegion('');
      setCrimeType('');
      setDescription('');
      setFiles([]);
      e.target.reset();
    } catch (err) {
      setStatus({ type: 'error', text: err.message, warnings: [] });
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="container">
      <div className="card" style={{ maxWidth: 680, margin: '0 auto' }}>
        <h1>Report a Crime</h1>
        <p className="muted">
          Submit incident details and optional image/video evidence (.jpg, .png, .mp4, .mov, .avi;
          max 20 MB/file, 50 MB total).
        </p>

        {status.text && (
          <div className={`alert ${status.type === 'success' ? 'alert-success' : 'alert-error'}`}>
            {status.text}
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

          <div className="form-group">
            <label htmlFor="report-desc">Description</label>
            <textarea
              id="report-desc"
              rows={4}
              className="form-control"
              placeholder="Describe the incident..."
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              required
            />
          </div>

          <div className="form-group">
            <label htmlFor="report-files">Upload Evidence (Images &amp; Videos)</label>
            <input
              id="report-files"
              type="file"
              className="form-control"
              multiple
              accept="image/*,video/*"
              onChange={(e) => setFiles(Array.from(e.target.files || []))}
            />
          </div>

          <button type="submit" className="btn btn-primary" disabled={submitting}>
            {submitting ? 'Submitting...' : 'Submit Report'}
          </button>
        </form>
      </div>
    </div>
  );
}
