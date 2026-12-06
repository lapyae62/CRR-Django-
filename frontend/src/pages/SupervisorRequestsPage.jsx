import { useCallback, useEffect, useMemo, useState } from 'react';
import { apiRequest } from '../api/client';
import { usePreferences } from '../context/PreferencesContext';
import PaginationBar, { paginateList } from '../components/PaginationBar';

export default function SupervisorRequestsPage() {
  const [regionRequests, setRegionRequests] = useState([]);
  const [rankRequests, setRankRequests] = useState([]);
  const [regionPage, setRegionPage] = useState(1);
  const [rankPage, setRankPage] = useState(1);
  const [tab, setTab] = useState('pending');
  const [loading, setLoading] = useState(true);
  const [feedback, setFeedback] = useState({ type: '', text: '' });
  const { formatDateTime, t } = usePreferences();

  const loadRequests = useCallback(async () => {
    setLoading(true);
    try {
      const data = await apiRequest(`/api/supervisor/change-requests/?status=${tab}`);
      setRegionRequests(data.region_requests || []);
      setRankRequests(data.rank_requests || []);
    } catch (err) {
      setFeedback({ type: 'error', text: err.message });
    } finally {
      setLoading(false);
    }
  }, [tab]);

  useEffect(() => {
    loadRequests();
  }, [loadRequests]);

  const handleAction = async (type, id, action) => {
    try {
      const res = await apiRequest(`/api/supervisor/change-requests/${type}/${id}/${action}/`, {
        method: 'POST',
      });
      setFeedback({ type: 'success', text: res.message });
      loadRequests();
    } catch (err) {
      setFeedback({ type: 'error', text: err.message });
    }
  };

  const { items: pagedRegion, pagination: regionPagination } = useMemo(
    () => paginateList(regionRequests, regionPage, 10),
    [regionRequests, regionPage]
  );
  const { items: pagedRank, pagination: rankPagination } = useMemo(
    () => paginateList(rankRequests, rankPage, 10),
    [rankRequests, rankPage]
  );

  return (
    <div className="container">
      <div className="page-header">
        <h1>{t('station_change_requests')}</h1>
        <div className="tabs-bar">
          <button
            type="button"
            className={`tab-btn ${tab === 'pending' ? 'active' : ''}`}
            onClick={() => setTab('pending')}
          >
            {t('pending_tab')}
          </button>
          <button
            type="button"
            className={`tab-btn ${tab === 'processed' ? 'active' : ''}`}
            onClick={() => setTab('processed')}
          >
            {t('processed_tab')}
          </button>
        </div>
      </div>

      {feedback.text && (
        <div className={`alert ${feedback.type === 'success' ? 'alert-success' : 'alert-error'}`}>
          {feedback.text}
        </div>
      )}

      <h3>{t('region_change_requests')}</h3>
      <div className="table-wrap" style={{ marginBottom: '2rem' }}>
        <table>
          <thead>
            <tr>
              <th>Officer</th>
              <th>Current Location</th>
              <th>Requested Location</th>
              <th>Date</th>
              <th>{tab === 'pending' ? t('th_actions') : t('th_status')}</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr><td colSpan={5}>{t('loading')}</td></tr>
            ) : pagedRegion.length === 0 ? (
              <tr><td colSpan={5}>No {tab} region change requests.</td></tr>
            ) : (
              pagedRegion.map((r) => (
                <tr key={r.id}>
                  <td>{r.username} {r.rank ? `(${r.rank})` : ''}</td>
                  <td>{r.current_state}, {r.current_city}, {r.current_station}</td>
                  <td>{r.new_state}, {r.new_city}, {r.new_station}</td>
                  <td>{formatDateTime(r.created_at)}</td>
                  <td className="actions-row">
                    {tab === 'pending' ? (
                      <>
                        <button
                          type="button"
                          className="btn btn-success btn-sm"
                          onClick={() => handleAction('region', r.id, 'accept')}
                        >
                          {t('accept')}
                        </button>
                        <button
                          type="button"
                          className="btn btn-danger btn-sm"
                          onClick={() => handleAction('region', r.id, 'reject')}
                        >
                          {t('reject')}
                        </button>
                      </>
                    ) : (
                      <span className={`badge badge-${r.status.toLowerCase() === 'rejected' ? 'rejected' : 'resolved'}`}>
                        {r.status}
                      </span>
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
      <PaginationBar pagination={regionPagination} onPageChange={setRegionPage} />

      <h3>{t('rank_change_requests')}</h3>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Officer</th>
              <th>Current Rank</th>
              <th>Requested Rank</th>
              <th>Date</th>
              <th>{tab === 'pending' ? t('th_actions') : t('th_status')}</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr><td colSpan={5}>{t('loading')}</td></tr>
            ) : pagedRank.length === 0 ? (
              <tr><td colSpan={5}>No {tab} rank change requests.</td></tr>
            ) : (
              pagedRank.map((r) => (
                <tr key={r.id}>
                  <td>{r.username}</td>
                  <td>{r.current_rank}</td>
                  <td>{r.requested_rank}</td>
                  <td>{formatDateTime(r.created_at)}</td>
                  <td className="actions-row">
                    {tab === 'pending' ? (
                      <>
                        <button
                          type="button"
                          className="btn btn-success btn-sm"
                          onClick={() => handleAction('rank', r.id, 'accept')}
                        >
                          {t('accept')}
                        </button>
                        <button
                          type="button"
                          className="btn btn-danger btn-sm"
                          onClick={() => handleAction('rank', r.id, 'reject')}
                        >
                          {t('reject')}
                        </button>
                      </>
                    ) : (
                      <span className={`badge badge-${r.status.toLowerCase() === 'rejected' ? 'rejected' : 'resolved'}`}>
                        {r.status}
                      </span>
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
      <PaginationBar pagination={rankPagination} onPageChange={setRankPage} />
    </div>
  );
}
