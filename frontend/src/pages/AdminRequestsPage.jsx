import { useEffect, useState } from 'react';
import { apiRequest } from '../api/client';

export default function AdminRequestsPage() {
  const [rankRequests, setRankRequests] = useState([]);
  const [regionRequests, setRegionRequests] = useState([]);
  const [loading, setLoading] = useState(true);
  const [feedback, setFeedback] = useState({ type: '', text: '' });

  const loadRequests = async () => {
    setLoading(true);
    try {
      const data = await apiRequest('/api/admin/requests/');
      setRankRequests(data.rank_requests || []);
      setRegionRequests(data.region_requests || []);
    } catch (err) {
      setFeedback({ type: 'error', text: err.message });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadRequests();
  }, []);

  const handleAction = async (requestType, requestId, action) => {
    try {
      const res = await apiRequest('/api/admin/requests/', {
        method: 'POST',
        body: { request_type: requestType, request_id: requestId, action },
      });
      setFeedback({ type: 'success', text: res.message });
      loadRequests();
    } catch (err) {
      setFeedback({ type: 'error', text: err.message });
    }
  };

  return (
    <div className="container">
      <div className="page-header">
        <h1>Final Change Approvals</h1>
      </div>

      {feedback.text && (
        <div className={`alert ${feedback.type === 'success' ? 'alert-success' : 'alert-error'}`}>
          {feedback.text}
        </div>
      )}

      <h3>Supervisor-Accepted Rank Changes</h3>
      <div className="table-wrap" style={{ marginBottom: '2rem' }}>
        <table>
          <thead>
            <tr>
              <th>Officer</th>
              <th>Police ID</th>
              <th>Current Rank</th>
              <th>Requested Rank</th>
              <th>Station</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr><td colSpan={6}>Loading...</td></tr>
            ) : rankRequests.length === 0 ? (
              <tr><td colSpan={6}>No accepted rank change requests awaiting approval.</td></tr>
            ) : (
              rankRequests.map((r) => (
                <tr key={r.id}>
                  <td>{r.username}</td>
                  <td>{r.policeid ?? '—'}</td>
                  <td>{r.current_rank}</td>
                  <td>{r.requested_rank}</td>
                  <td>{[r.state, r.city, r.station].filter(Boolean).join(', ') || '—'}</td>
                  <td className="actions-row">
                    <button
                      type="button"
                      className="btn btn-success btn-sm"
                      onClick={() => handleAction('rank', r.id, 'apply')}
                    >
                      Approve &amp; Apply
                    </button>
                    <button
                      type="button"
                      className="btn btn-danger btn-sm"
                      onClick={() => handleAction('rank', r.id, 'reject')}
                    >
                      Reject
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      <h3>Supervisor-Accepted Region Changes</h3>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Officer</th>
              <th>Police ID</th>
              <th>Current Location</th>
              <th>Requested Location</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr><td colSpan={5}>Loading...</td></tr>
            ) : regionRequests.length === 0 ? (
              <tr><td colSpan={5}>No accepted region change requests awaiting approval.</td></tr>
            ) : (
              regionRequests.map((r) => (
                <tr key={r.id}>
                  <td>{r.username}</td>
                  <td>{r.policeid ?? '—'}</td>
                  <td>{r.current_state}, {r.current_city}, {r.current_station}</td>
                  <td>{r.new_state}, {r.new_city}, {r.new_station}</td>
                  <td className="actions-row">
                    <button
                      type="button"
                      className="btn btn-success btn-sm"
                      onClick={() => handleAction('region', r.id, 'apply')}
                    >
                      Approve &amp; Apply
                    </button>
                    <button
                      type="button"
                      className="btn btn-danger btn-sm"
                      onClick={() => handleAction('region', r.id, 'reject')}
                    >
                      Reject
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
