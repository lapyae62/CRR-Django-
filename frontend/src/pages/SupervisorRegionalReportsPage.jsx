import { useEffect, useState } from 'react';
import { apiRequest } from '../api/client';

export default function SupervisorRegionalReportsPage() {
  const [reports, setReports] = useState([]);
  const [officers, setOfficers] = useState([]);
  const [selectedReport, setSelectedReport] = useState(null);
  const [selectedOfficerId, setSelectedOfficerId] = useState('');
  const [loading, setLoading] = useState(true);
  const [feedback, setFeedback] = useState({ type: '', text: '' });

  const loadData = async () => {
    setLoading(true);
    try {
      const data = await apiRequest('/api/supervisor/regional-reports/');
      setReports(data.reports || []);
      setOfficers(data.officers || []);
    } catch (err) {
      setFeedback({ type: 'error', text: err.message });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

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
              <th>ID</th>
              <th>Crime Type</th>
              <th>Date</th>
              <th>Description</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr><td colSpan={5}>Loading reports...</td></tr>
            ) : reports.length === 0 ? (
              <tr><td colSpan={5}>No unassigned reports in your region.</td></tr>
            ) : (
              reports.map((r) => (
                <tr key={r.id}>
                  <td>#{r.id}</td>
                  <td>{r.crimetype}</td>
                  <td>{r.reportdate ? new Date(r.reportdate).toLocaleString() : '—'}</td>
                  <td>{r.description}</td>
                  <td>
                    <button
                      type="button"
                      className="btn btn-primary btn-sm"
                      onClick={() => {
                        setSelectedReport(r);
                        setSelectedOfficerId(officers[0]?.id ? String(officers[0].id) : '');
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
                      <option key={o.id} value={o.id}>
                        {o.username} ({o.rank})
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
    </div>
  );
}
