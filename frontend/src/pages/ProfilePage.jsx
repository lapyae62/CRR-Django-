import { useEffect, useMemo, useState } from 'react';
import { apiRequest } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { usePreferences } from '../context/PreferencesContext';
import PaginationBar, { paginateList } from '../components/PaginationBar';
import { CITY_OPTIONS, DEFAULT_STATIONS, RANKS, REGIONS } from '../constants/regions';

export default function ProfilePage() {
  const { user } = useAuth();
  const { t } = usePreferences();
  const [requests, setRequests] = useState({ region_requests: [], rank_requests: [] });
  const [regionPage, setRegionPage] = useState(1);
  const [rankPage, setRankPage] = useState(1);
  const [showRegionModal, setShowRegionModal] = useState(false);
  const [showRankModal, setShowRankModal] = useState(false);
  const [state, setState] = useState('');
  const [city, setCity] = useState('');
  const [station, setStation] = useState('');
  const [newRank, setNewRank] = useState('Constable');
  const [feedback, setFeedback] = useState({ type: '', text: '' });

  const loadRequests = async () => {
    try {
      const data = await apiRequest('/api/profile/requests/');
      setRequests(data);
    } catch (err) {
      setFeedback({ type: 'error', text: err.message });
    }
  };

  useEffect(() => {
    loadRequests();
  }, []);

  const handleRegionSubmit = async (e) => {
    e.preventDefault();
    try {
      const res = await apiRequest('/api/profile/region-change/', {
        method: 'POST',
        body: { state, city, station },
      });
      setFeedback({ type: 'success', text: res.message });
      setShowRegionModal(false);
      setState('');
      setCity('');
      setStation('');
      loadRequests();
    } catch (err) {
      setFeedback({ type: 'error', text: err.message });
    }
  };

  const handleRankSubmit = async (e) => {
    e.preventDefault();
    try {
      const res = await apiRequest('/api/profile/rank-change/', {
        method: 'POST',
        body: { new_rank: newRank },
      });
      setFeedback({ type: 'success', text: res.message });
      setShowRankModal(false);
      loadRequests();
    } catch (err) {
      setFeedback({ type: 'error', text: err.message });
    }
  };

  const cities = state ? CITY_OPTIONS[state] || [] : [];
  const stations = city ? DEFAULT_STATIONS : [];

  const { items: pagedRegion, pagination: regionPagination } = useMemo(
    () => paginateList(requests.region_requests || [], regionPage, 5),
    [requests.region_requests, regionPage]
  );
  const { items: pagedRank, pagination: rankPagination } = useMemo(
    () => paginateList(requests.rank_requests || [], rankPage, 5),
    [requests.rank_requests, rankPage]
  );

  return (
    <div className="container">
      <div className="page-header">
        <h1>{t('nav_profile')}</h1>
        <div className="actions-row">
          <button type="button" className="btn btn-primary" onClick={() => setShowRegionModal(true)}>
            Request Region Change
          </button>
          <button type="button" className="btn btn-warning" onClick={() => setShowRankModal(true)}>
            Request Rank Change
          </button>
        </div>
      </div>

      {feedback.text && (
        <div className={`alert ${feedback.type === 'success' ? 'alert-success' : 'alert-error'}`}>
          {feedback.text}
        </div>
      )}

      <div className="table-wrap" style={{ marginBottom: '2rem' }}>
        <table>
          <tbody>
            <tr><th>Username</th><td>{user?.username}</td></tr>
            <tr><th>Full Name</th><td>{[user?.first_name, user?.last_name].filter(Boolean).join(' ') || '—'}</td></tr>
            <tr><th>Police ID</th><td>{user?.policeid ?? '—'}</td></tr>
            <tr><th>Rank</th><td>{user?.rank || '—'}</td></tr>
            <tr><th>Email</th><td>{user?.email || '—'}</td></tr>
            <tr><th>State</th><td>{user?.state || '—'}</td></tr>
            <tr><th>City</th><td>{user?.city || '—'}</td></tr>
            <tr><th>Station</th><td>{user?.station || '—'}</td></tr>
          </tbody>
        </table>
      </div>

      <div className="grid-3" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(340px, 1fr))' }}>
        <div className="card">
          <h3>My Region Change Requests</h3>
          {requests.region_requests.length === 0 ? (
            <p className="muted">No region change requests submitted.</p>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Requested Location</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {pagedRegion.map((r) => (
                  <tr key={r.id}>
                    <td>{r.new_state}, {r.new_city}, {r.new_station}</td>
                    <td><span className={`badge badge-${r.status.toLowerCase()}`}>{t(r.status)}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <PaginationBar pagination={regionPagination} onPageChange={setRegionPage} />
        </div>

        <div className="card">
          <h3>My Rank Change Requests</h3>
          {requests.rank_requests.length === 0 ? (
            <p className="muted">No rank change requests submitted.</p>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Requested Rank</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {pagedRank.map((r) => (
                  <tr key={r.id}>
                    <td>{r.requested_rank}</td>
                    <td><span className={`badge badge-${r.status.toLowerCase()}`}>{t(r.status)}</span></td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <PaginationBar pagination={rankPagination} onPageChange={setRankPage} />
        </div>
      </div>

      {showRegionModal && (
        <div className="modal-backdrop">
          <div className="modal">
            <div className="modal-header">
              <h3>Request Region Change</h3>
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => setShowRegionModal(false)}>
                Close
              </button>
            </div>
            <form onSubmit={handleRegionSubmit} className="form-grid">
              <div className="form-group">
                <label>New State</label>
                <select
                  className="form-control"
                  value={state}
                  onChange={(e) => {
                    setState(e.target.value);
                    setCity('');
                    setStation('');
                  }}
                  required
                >
                  <option value="">Select State</option>
                  {REGIONS.map((r) => (
                    <option key={r} value={r}>{r}</option>
                  ))}
                </select>
              </div>
              <div className="form-group">
                <label>New City</label>
                <select
                  className="form-control"
                  value={city}
                  onChange={(e) => {
                    setCity(e.target.value);
                    setStation('');
                  }}
                  disabled={!state}
                  required
                >
                  <option value="">Select City</option>
                  {cities.map((c) => (
                    <option key={c} value={c}>{c}</option>
                  ))}
                </select>
              </div>
              <div className="form-group">
                <label>New Station</label>
                <select
                  className="form-control"
                  value={station}
                  onChange={(e) => setStation(e.target.value)}
                  disabled={!city}
                  required
                >
                  <option value="">Select Station</option>
                  {stations.map((s) => (
                    <option key={s} value={s}>{s}</option>
                  ))}
                </select>
              </div>
              <button type="submit" className="btn btn-primary">Submit Request</button>
            </form>
          </div>
        </div>
      )}

      {showRankModal && (
        <div className="modal-backdrop">
          <div className="modal">
            <div className="modal-header">
              <h3>Request Rank Change</h3>
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => setShowRankModal(false)}>
                Close
              </button>
            </div>
            <form onSubmit={handleRankSubmit} className="form-grid">
              <div className="form-group">
                <label>Desired Rank</label>
                <select
                  className="form-control"
                  value={newRank}
                  onChange={(e) => setNewRank(e.target.value)}
                  required
                >
                  {RANKS.filter((r) => r !== 'Admin').map((r) => (
                    <option key={r} value={r}>{r}</option>
                  ))}
                </select>
              </div>
              <button type="submit" className="btn btn-success">Submit Request</button>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
