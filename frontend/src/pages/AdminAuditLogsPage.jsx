import { useEffect, useState } from 'react';
import { apiRequest } from '../api/client';
import PaginationBar from '../components/PaginationBar';

export default function AdminAuditLogsPage() {
  const [logs, setLogs] = useState([]);
  const [pagination, setPagination] = useState(null);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    setLoading(true);
    apiRequest(`/api/admin/audit-logs/?page=${page}`)
      .then((data) => {
        setLogs(data.logs || []);
        setPagination(data.pagination || null);
      })
      .catch((err) => setError(err.message))
      .finally(() => setLoading(false));
  }, [page]);

  return (
    <div className="container">
      <div className="page-header">
        <h1>System Audit Logs</h1>
      </div>

      {error && <div className="alert alert-error">{error}</div>}

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Timestamp</th>
              <th>Actor</th>
              <th>Action</th>
              <th>Target</th>
              <th>Details</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr><td colSpan={5}>Loading audit logs...</td></tr>
            ) : logs.length === 0 ? (
              <tr><td colSpan={5}>No audit logs recorded yet.</td></tr>
            ) : (
              logs.map((log) => (
                <tr key={log.id}>
                  <td>{new Date(log.created_at).toLocaleString()}</td>
                  <td>{log.actor}</td>
                  <td><code>{log.action}</code></td>
                  <td>{log.target_type ? `${log.target_type}${log.target_id ? ` #${log.target_id}` : ''}` : '—'}</td>
                  <td>{log.details || '—'}</td>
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
