import { useEffect, useState } from 'react';
import { apiRequest } from '../api/client';

export default function OfficerManageCasesPage() {
  const [cases, setCases] = useState([]);
  const [loading, setLoading] = useState(true);
  const [editingCase, setEditingCase] = useState(null);
  const [suspects, setSuspects] = useState('');
  const [culprit, setCulprit] = useState('');
  const [casedescription, setCasedescription] = useState('');
  const [confirmed, setConfirmed] = useState(false);
  const [files, setFiles] = useState([]);
  const [feedback, setFeedback] = useState({ type: '', text: '' });

  const loadCases = async () => {
    setLoading(true);
    try {
      const data = await apiRequest('/api/officer/cases/');
      setCases(data.cases || []);
    } catch (err) {
      setFeedback({ type: 'error', text: err.message });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadCases();
  }, []);

  const openEditor = (c) => {
    setEditingCase(c);
    setSuspects(c.suspects || '');
    setCulprit(c.culprit || '');
    setCasedescription(c.casedescription || '');
    setConfirmed(Boolean(c.confirmed));
    setFiles([]);
  };

  const handleUpdate = async (e) => {
    e.preventDefault();
    const formData = new FormData();
    formData.append('suspects', suspects);
    formData.append('culprit', culprit);
    formData.append('casedescription', casedescription);
    formData.append('confirmed', confirmed ? 'true' : 'false');
    for (const file of files) {
      formData.append('evidence_files', file);
    }

    try {
      const res = await apiRequest(`/api/officer/cases/${editingCase.id}/`, {
        method: 'POST',
        body: formData,
      });
      setFeedback({ type: 'success', text: res.message });
      setEditingCase(null);
      loadCases();
    } catch (err) {
      setFeedback({ type: 'error', text: err.message });
    }
  };

  return (
    <div className="container">
      <div className="page-header">
        <h1>Manage Your Cases</h1>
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
              <th>Case ID</th>
              <th>Report</th>
              <th>Suspects</th>
              <th>Culprit</th>
              <th>Description</th>
              <th>Confirmed</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr><td colSpan={7}>Loading cases...</td></tr>
            ) : cases.length === 0 ? (
              <tr><td colSpan={7}>No cases found. Take an assigned case first.</td></tr>
            ) : (
              cases.map((c) => (
                <tr key={c.id}>
                  <td>#{c.id}</td>
                  <td>#{c.report_id} ({c.crimetype})</td>
                  <td>{c.suspects || '—'}</td>
                  <td>{c.culprit || '—'}</td>
                  <td>{c.casedescription || '—'}</td>
                  <td>
                    <span className={`badge ${c.confirmed ? 'badge-resolved' : 'badge-pending'}`}>
                      {c.confirmed ? 'Confirmed' : 'In Progress'}
                    </span>
                  </td>
                  <td>
                    <button type="button" className="btn btn-primary btn-sm" onClick={() => openEditor(c)}>
                      Update
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {editingCase && (
        <div className="modal-backdrop">
          <div className="modal">
            <div className="modal-header">
              <h3>Update Case #{editingCase.id}</h3>
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => setEditingCase(null)}>
                Close
              </button>
            </div>
            <form onSubmit={handleUpdate} className="form-grid">
              <div className="form-group">
                <label>Suspects</label>
                <input
                  type="text"
                  className="form-control"
                  value={suspects}
                  onChange={(e) => setSuspects(e.target.value)}
                />
              </div>
              <div className="form-group">
                <label>Culprit</label>
                <input
                  type="text"
                  className="form-control"
                  value={culprit}
                  onChange={(e) => setCulprit(e.target.value)}
                />
              </div>
              <div className="form-group">
                <label>Case Description</label>
                <textarea
                  rows={3}
                  className="form-control"
                  value={casedescription}
                  onChange={(e) => setCasedescription(e.target.value)}
                />
              </div>
              <div className="form-group">
                <label style={{ display: 'flex', alignItems: 'center', gap: '0.5rem' }}>
                  <input
                    type="checkbox"
                    checked={confirmed}
                    onChange={(e) => setConfirmed(e.target.checked)}
                  />
                  Mark case as confirmed / resolved
                </label>
              </div>
              <div className="form-group">
                <label>Upload Additional Evidence (Images / Videos)</label>
                <input
                  type="file"
                  className="form-control"
                  multiple
                  accept="image/*,video/*"
                  onChange={(e) => setFiles(Array.from(e.target.files || []))}
                />
              </div>
              <button type="submit" className="btn btn-success">Save Case Update</button>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
