import { useEffect, useMemo, useState } from 'react';
import { apiRequest } from '../api/client';
import { usePreferences } from '../context/PreferencesContext';
import PaginationBar, { paginateList } from '../components/PaginationBar';

export default function AdminRequestsPage() {
  const { t } = usePreferences();
  const [rankRequests, setRankRequests] = useState([]);
  const [regionRequests, setRegionRequests] = useState([]);
  const [rankPage, setRankPage] = useState(1);
  const [regionPage, setRegionPage] = useState(1);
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

  const { items: pagedRank, pagination: rankPagination } = useMemo(
    () => paginateList(rankRequests, rankPage, 10),
    [rankRequests, rankPage]
  );
  const { items: pagedRegion, pagination: regionPagination } = useMemo(
    () => paginateList(regionRequests, regionPage, 10),
    [regionRequests, regionPage]
  );

  return (
    <div className="container">
      <div className="page-header">
        <h1>{t('nav_final_approvals')}</h1>
      </div>

      {feedback.text && (
        <div className={`alert ${feedback.type === 'success' ? 'alert-success' : 'alert-error'}`}>
          {feedback.text}
        </div>
      )}

      <h3>{t('supervisor_accepted_rank')}</h3>
      <div className="table-wrap" style={{ marginBottom: '2rem' }}>
        <table>
          <thead>
            <tr>
              <th>Officer</th>
              <th>{t('th_police_id')}</th>
              <th>Current Rank</th>
              <th>Requested Rank</th>
              <th>{t('th_station')}</th>
              <th>{t('th_actions')}</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr><td colSpan={6}>{t('loading')}</td></tr>
            ) : pagedRank.length === 0 ? (
              <tr><td colSpan={6}>No accepted rank change requests awaiting approval.</td></tr>
            ) : (
              pagedRank.map((r) => (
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
      <PaginationBar pagination={rankPagination} onPageChange={setRankPage} />

      <h3>{t('supervisor_accepted_region')}</h3>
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
              pagedRegion.map((r) => (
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
      <PaginationBar pagination={regionPagination} onPageChange={setRegionPage} />
    </div>
  );
}
