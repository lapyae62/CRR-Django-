import { useEffect, useState } from 'react';
import { apiRequest } from '../api/client';

export default function OfficerAssignedCasesPage() {
  const [assigned, setAssigned] = useState([]);
  const [taken, setTaken] = useState([]);
  const [loading, setLoading] = useState(true);
  const [feedback, setFeedback] = useState({ type: '', text: '' });

  const loadData = async () => {
    setLoading(true);
    try {
      const data = await apiRequest('/api/officer/assigned-cases/');
      setAssigned(data.assigned_cases || []);
      setTaken(data.taken_cases || []);
    } catch (err) {
      setFeedback({ type: 'error', text: err.message });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, []);

  const handleTakeCase = async (reportId) => {
    try {
      const res = await apiRequest('/api/officer/take-case/', {
        method: 'POST',
        body: { report_id: reportId },
      });
      setFeedback({ type: 'success', text: res.message });
      loadData();
    } catch (err) {
      setFeedback({ type: 'error', text: err.message });
    }
  };

  return (
    <div className="container">
      <div className="page-header">
        <h1>Assigned Cases</h1>
      </div>

      {feedback.text && (
        <div className={`alert ${feedback.type === 'success' ? 'alert-success' : 'alert-error'}`}>
          {feedback.text}
        </div>
      )}

      <h3>Pending Acceptance</h3>
      <div className="table-wrap" style={{ marginBottom: '2rem' }}>
        <table>
          <thead>
            <tr>
              <th>Report ID</th>
              <th>Region</th>
              <th>Crime Type</th>
              <th>Description</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr><td colSpan={5}>Loading...</td></tr>
            ) : assigned.length === 0 ? (
              <tr><td colSpan={5}>No new assigned cases.</td></tr>
            ) : (
              assigned.map((r) => (
                <tr key={r.id}>
                  <td>#{r.id}</td>
                  <td>{r.regionname}</td>
                  <td>{r.crimetype}</td>
                  <td>{r.description}</td>
                  <td>
                    <button type="button" className="btn btn-success btn-sm" onClick={() => handleTakeCase(r.id)}>
                      Take Case
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      <h3>Previously Taken</h3>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Report ID</th>
              <th>Region</th>
              <th>Crime Type</th>
              <th>Description</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {taken.length === 0 ? (
              <tr><td colSpan={5}>No taken cases yet.</td></tr>
            ) : (
              taken.map((r) => (
                <tr key={r.id}>
                  <td>#{r.id}</td>
                  <td>{r.regionname}</td>
                  <td>{r.crimetype}</td>
                  <td>{r.description}</td>
                  <td><span className="badge badge-taken">{r.status}</span></td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
