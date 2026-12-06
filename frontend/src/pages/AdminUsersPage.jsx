import { useCallback, useEffect, useRef, useState } from 'react';
import { apiRequest } from '../api/client';
import { usePreferences } from '../context/PreferencesContext';
import PaginationBar from '../components/PaginationBar';
import { CITY_OPTIONS, DEFAULT_STATIONS, RANKS, REGIONS } from '../constants/regions';

const EMPTY_FORM = {
  username: '',
  password: '',
  policeid: '',
  rank: 'Constable',
  email: '',
  state: '',
  city: '',
  station: '',
};

export default function AdminUsersPage() {
  const { t } = usePreferences();
  const [users, setUsers] = useState([]);
  const [pagination, setPagination] = useState(null);
  const [page, setPage] = useState(1);
  const [q, setQ] = useState('');
  const [rankFilter, setRankFilter] = useState('');
  const [stateFilter, setStateFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [modalMode, setModalMode] = useState(null); // 'add' | 'edit' | null
  const [editingId, setEditingId] = useState(null);
  const [form, setForm] = useState(EMPTY_FORM);
  const [feedback, setFeedback] = useState({ type: '', text: '' });
  const searchRef = useRef(null);

  useEffect(() => {
    const onKeyDown = (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key === '/') {
        e.preventDefault();
        searchRef.current?.focus();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const loadUsers = useCallback(async (targetPage = page) => {
    setLoading(true);
    const params = new URLSearchParams({ page: String(targetPage) });
    if (q) params.set('q', q);
    if (rankFilter) params.set('rank', rankFilter);
    if (stateFilter) params.set('state', stateFilter);
    try {
      const data = await apiRequest(`/api/admin/users/?${params.toString()}`);
      setUsers(data.users || []);
      setPagination(data.pagination || null);
    } catch (err) {
      setFeedback({ type: 'error', text: err.message });
    } finally {
      setLoading(false);
    }
  }, [page, q, rankFilter, stateFilter]);

  useEffect(() => {
    loadUsers(page);
  }, [page, loadUsers]);

  const openAdd = () => {
    setForm(EMPTY_FORM);
    setEditingId(null);
    setModalMode('add');
  };

  const openEdit = (u) => {
    setForm({
      username: u.username || '',
      password: '',
      policeid: u.policeid ?? '',
      rank: u.rank || 'Constable',
      email: u.email || '',
      state: u.state || '',
      city: u.city || '',
      station: u.station || '',
    });
    setEditingId(u.id);
    setModalMode('edit');
  };

  const handleSave = async (e) => {
    e.preventDefault();
    try {
      if (modalMode === 'add') {
        const res = await apiRequest('/api/admin/users/', {
          method: 'POST',
          body: form,
        });
        setFeedback({ type: 'success', text: res.message });
      } else {
        const payload = { ...form };
        if (!payload.password) delete payload.password;
        const res = await apiRequest(`/api/admin/users/${editingId}/`, {
          method: 'PUT',
          body: payload,
        });
        setFeedback({ type: 'success', text: res.message });
      }
      setModalMode(null);
      loadUsers();
    } catch (err) {
      setFeedback({ type: 'error', text: err.message });
    }
  };

  const handleDelete = async (u) => {
    if (!window.confirm(`Delete user "${u.username}"?`)) return;
    try {
      const res = await apiRequest(`/api/admin/users/${u.id}/`, {
        method: 'DELETE',
      });
      setFeedback({ type: 'success', text: res.message });
      loadUsers();
    } catch (err) {
      setFeedback({ type: 'error', text: err.message });
    }
  };

  const cities = form.state ? CITY_OPTIONS[form.state] || [] : [];
  const stations = form.city ? DEFAULT_STATIONS : [];

  return (
    <div className="container">
      <div className="page-header">
        <h1>{t('nav_user_management')}</h1>
        <button type="button" className="btn btn-primary" onClick={openAdd}>
          {t('add_new_user')}
        </button>
      </div>

      {feedback.text && (
        <div className={`alert ${feedback.type === 'success' ? 'alert-success' : 'alert-error'}`}>
          {feedback.text}
        </div>
      )}

      <div className="card" style={{ marginBottom: '1rem', padding: '1rem' }}>
        <div className="actions-row">
          <div className="search-wrap">
            <input
              ref={searchRef}
              type="search"
              className="form-control"
              placeholder={t('search_users_ph')}
              value={q}
              onChange={(e) => { setQ(e.target.value); setPage(1); }}
            />
            <span className="search-kbd">Ctrl + /</span>
          </div>
          <select className="form-control" value={rankFilter} onChange={(e) => { setRankFilter(e.target.value); setPage(1); }}>
            <option value="">{t('all_ranks')}</option>
            {RANKS.map((r) => <option key={r} value={r}>{r}</option>)}
          </select>
          <select className="form-control" value={stateFilter} onChange={(e) => { setStateFilter(e.target.value); setPage(1); }}>
            <option value="">{t('all_states')}</option>
            {REGIONS.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </div>
      </div>

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>{t('th_id')}</th>
              <th>{t('th_username')}</th>
              <th>{t('th_police_id')}</th>
              <th>{t('th_rank')}</th>
              <th>{t('duty_status')}</th>
              <th>2FA</th>
              <th>{t('th_state')}</th>
              <th>{t('th_city')}</th>
              <th>{t('th_station')}</th>
              <th>{t('th_actions')}</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr><td colSpan={10}>{t('loading_users')}</td></tr>
            ) : users.length === 0 ? (
              <tr><td colSpan={10}>{t('no_users_found')}</td></tr>
            ) : (
              users.map((u) => (
                <tr key={u.id}>
                  <td>{u.id}</td>
                  <td>
                    <div><strong>{u.username}</strong></div>
                    <div className="muted" style={{ fontSize: '0.78rem' }}>{u.email || '—'}</div>
                  </td>
                  <td>{u.policeid ?? '—'}</td>
                  <td>{u.rank || '—'}</td>
                  <td>
                    <span className={`badge ${u.duty_status === 'Off Duty' ? 'badge-rejected' : u.duty_status === 'On Patrol' ? 'badge-assigned' : 'badge-resolved'}`}>
                      {u.duty_status || 'On Duty'}
                    </span>
                  </td>
                  <td>
                    <span className={`badge ${u.totp_enabled ? 'badge-resolved' : 'badge-pending'}`}>
                      {u.totp_enabled ? t('enabled') : t('off')}
                    </span>
                  </td>
                  <td>{u.state || '—'}</td>
                  <td>{u.city || '—'}</td>
                  <td>{u.station || '—'}</td>
                  <td className="actions-row">
                    <button type="button" className="btn btn-warning btn-sm" onClick={() => openEdit(u)}>
                      {t('edit')}
                    </button>
                    <button type="button" className="btn btn-danger btn-sm" onClick={() => handleDelete(u)}>
                      {t('delete')}
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
      <PaginationBar pagination={pagination} onPageChange={setPage} />

      {modalMode && (
        <div className="modal-backdrop">
          <div className="modal">
            <div className="modal-header">
              <h3>{modalMode === 'add' ? 'Add New User' : `Edit User #${editingId}`}</h3>
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => setModalMode(null)}>
                Close
              </button>
            </div>
            <form onSubmit={handleSave} className="form-grid">
              <div className="form-group">
                <label>Username</label>
                <input
                  type="text"
                  className="form-control"
                  value={form.username}
                  onChange={(e) => setForm({ ...form, username: e.target.value })}
                  required
                />
              </div>
              <div className="form-group">
                <label>{modalMode === 'add' ? 'Password' : 'New Password (leave blank to keep)'}</label>
                <input
                  type="password"
                  className="form-control"
                  value={form.password}
                  onChange={(e) => setForm({ ...form, password: e.target.value })}
                  required={modalMode === 'add'}
                />
              </div>
              <div className="form-group">
                <label>Police ID</label>
                <input
                  type="number"
                  className="form-control"
                  value={form.policeid}
                  onChange={(e) => setForm({ ...form, policeid: e.target.value })}
                />
              </div>
              <div className="form-group">
                <label>Rank</label>
                <select
                  className="form-control"
                  value={form.rank}
                  onChange={(e) => setForm({ ...form, rank: e.target.value })}
                >
                  {RANKS.map((r) => (
                    <option key={r} value={r}>{r}</option>
                  ))}
                </select>
              </div>
              <div className="form-group">
                <label>Email</label>
                <input
                  type="email"
                  className="form-control"
                  value={form.email}
                  onChange={(e) => setForm({ ...form, email: e.target.value })}
                />
              </div>
              <div className="form-group">
                <label>State</label>
                <select
                  className="form-control"
                  value={form.state}
                  onChange={(e) => setForm({ ...form, state: e.target.value, city: '', station: '' })}
                >
                  <option value="">Select State</option>
                  {REGIONS.map((r) => (
                    <option key={r} value={r}>{r}</option>
                  ))}
                </select>
              </div>
              <div className="form-group">
                <label>City</label>
                <select
                  className="form-control"
                  value={form.city}
                  onChange={(e) => setForm({ ...form, city: e.target.value, station: '' })}
                  disabled={!form.state}
                >
                  <option value="">Select City</option>
                  {cities.map((c) => (
                    <option key={c} value={c}>{c}</option>
                  ))}
                </select>
              </div>
              <div className="form-group">
                <label>Station</label>
                <select
                  className="form-control"
                  value={form.station}
                  onChange={(e) => setForm({ ...form, station: e.target.value })}
                  disabled={!form.city}
                >
                  <option value="">Select Station</option>
                  {stations.map((s) => (
                    <option key={s} value={s}>{s}</option>
                  ))}
                </select>
              </div>
              <button type="submit" className="btn btn-primary">
                {modalMode === 'add' ? 'Create User' : 'Save Changes'}
              </button>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
