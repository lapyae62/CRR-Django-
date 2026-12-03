import { useCallback, useEffect, useState } from 'react';
import { apiRequest } from '../api/client';
import PaginationBar from '../components/PaginationBar';

export default function AdminFeedbackPage() {
  const [items, setItems] = useState([]);
  const [pagination, setPagination] = useState(null);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadFeedback = useCallback(async (targetPage = page) => {
    setLoading(true);
    try {
      const data = await apiRequest(`/api/admin/feedback/?page=${targetPage}`);
      setItems(data.feedback || []);
      setPagination(data.pagination || null);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  }, [page]);

  useEffect(() => {
    loadFeedback(page);
  }, [page, loadFeedback]);

  const toggleResolve = async (id) => {
    try {
      await apiRequest(`/api/admin/feedback/${id}/resolve/`, { method: 'POST' });
      loadFeedback(page);
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <div className="container">
      <div className="page-header">
        <h1>Citizen Feedback Inbox</h1>
      </div>

      {error && <div className="alert alert-error">{error}</div>}

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>From</th>
              <th>Email</th>
              <th>Message</th>
              <th>Submitted</th>
              <th>Status</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr><td colSpan={6}>Loading feedback...</td></tr>
            ) : items.length === 0 ? (
              <tr><td colSpan={6}>No feedback messages yet.</td></tr>
            ) : (
              items.map((f) => (
                <tr key={f.id}>
                  <td>{f.name}</td>
                  <td>{f.email}</td>
                  <td>{f.message}</td>
                  <td>{new Date(f.created_at).toLocaleString()}</td>
                  <td>
                    <span className={`badge ${f.resolved ? 'badge-resolved' : 'badge-pending'}`}>
                      {f.resolved ? 'Resolved' : 'Open'}
                    </span>
                  </td>
                  <td>
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() => toggleResolve(f.id)}
                    >
                      {f.resolved ? 'Reopen' : 'Mark Resolved'}
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
      <PaginationBar pagination={pagination} onPageChange={setPage} />
    </div>
  );
}
