import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { apiRequest } from '../api/client';
import { usePreferences } from '../context/PreferencesContext';
import { useToast } from '../context/ToastContext';
import PaginationBar, { paginateList } from '../components/PaginationBar';
import ReportDetailModal from '../components/ReportDetailModal';

const CASE_STATUS_FILTERS = ['All', 'In Progress', 'Escalated', 'Confirmed'];

export default function OfficerManageCasesPage() {
  const { formatDateTime, t } = usePreferences();
  const [cases, setCases] = useState([]);
  const [q, setQ] = useState('');
  const [statusFilter, setStatusFilter] = useState('All');
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [editingCase, setEditingCase] = useState(null);
  const [modalTab, setModalTab] = useState('details');
  const [viewingCase, setViewingCase] = useState(null);
  const [suspects, setSuspects] = useState('');
  const [culprit, setCulprit] = useState('');
  const [casedescription, setCasedescription] = useState('');
  const [confirmed, setConfirmed] = useState(false);
  const [files, setFiles] = useState([]);
  const [newNote, setNewNote] = useState('');
  const [escalateReason, setEscalateReason] = useState('');
  const [feedback, setFeedback] = useState({ type: '', text: '' });
  const { addToast } = useToast();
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

  const loadCases = useCallback(async () => {
    setLoading(true);
    const params = new URLSearchParams();
    if (q) params.set('q', q);
    try {
      const data = await apiRequest(`/api/officer/cases/?${params.toString()}`);
      setCases(data.cases || []);
    } catch (err) {
      setFeedback({ type: 'error', text: err.message });
    } finally {
      setLoading(false);
    }
  }, [q]);

  useEffect(() => {
    loadCases();
  }, [loadCases]);

  const filteredCases = useMemo(() => {
    if (statusFilter === 'All') return cases;
    if (statusFilter === 'Confirmed') return cases.filter((c) => Boolean(c.confirmed));
    if (statusFilter === 'Escalated') return cases.filter((c) => !c.confirmed && Boolean(c.escalated));
    return cases.filter((c) => !c.confirmed && !c.escalated);
  }, [cases, statusFilter]);

  const { items: pagedCases, pagination: casesPagination } = useMemo(
    () => paginateList(filteredCases, page, 10),
    [filteredCases, page]
  );

  const openEditor = (c) => {
    setEditingCase(c);
    setModalTab('details');
    setSuspects(c.suspects || '');
    setCulprit(c.culprit || '');
    setCasedescription(c.casedescription || '');
    setConfirmed(Boolean(c.confirmed));
    setFiles([]);
    setNewNote('');
    setEscalateReason('');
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
      addToast(res.message, 'success');
      setEditingCase(null);
      loadCases();
    } catch (err) {
      setFeedback({ type: 'error', text: err.message });
      addToast(err.message, 'error');
    }
  };

  const handleAddNote = async (e) => {
    e.preventDefault();
    if (!newNote.trim()) return;
    try {
      const res = await apiRequest(`/api/officer/cases/${editingCase.id}/notes/`, {
        method: 'POST',
        body: { note: newNote },
      });
      setEditingCase((prev) => ({
        ...prev,
        notes: [...(prev.notes || []), res.note],
      }));
      setNewNote('');
      addToast('Investigation note added.', 'success');
      loadCases();
    } catch (err) {
      addToast(err.message, 'error');
    }
  };

  const handleEscalate = async (e) => {
    e.preventDefault();
    if (!escalateReason.trim()) return;
    try {
      const res = await apiRequest(`/api/officer/cases/${editingCase.id}/escalate/`, {
        method: 'POST',
        body: { reason: escalateReason },
      });
      setEditingCase(res.case);
      setEscalateReason('');
      addToast(res.message, 'warning');
      loadCases();
    } catch (err) {
      addToast(err.message, 'error');
    }
  };

  return (
    <div className="container">
      <div className="page-header">
        <h1>{t('nav_manage_cases')}</h1>
      </div>

      <div className="card" style={{ marginBottom: '1rem', padding: '1rem' }}>
        <div className="search-wrap" style={{ marginBottom: '0.75rem' }}>
          <input
            ref={searchRef}
            type="search"
            className="form-control"
            placeholder={t('search_cases_ph')}
            value={q}
            onChange={(e) => { setQ(e.target.value); setPage(1); }}
          />
          <span className="search-kbd">Ctrl + /</span>
        </div>

        <div className="filter-pills" role="group" aria-label="Case Status Filter">
          {CASE_STATUS_FILTERS.map((s) => (
            <button
              key={s}
              type="button"
              className={`filter-pill ${statusFilter === s ? 'active' : ''}`}
              onClick={() => { setStatusFilter(s); setPage(1); }}
            >
              {t(s)}
            </button>
          ))}
        </div>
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
              <th>{t('th_tracking_code')}</th>
              <th>{t('th_crime_type')}</th>
              <th>{t('th_suspects')}</th>
              <th>{t('th_culprit')}</th>
              <th>{t('th_notes_evidence')}</th>
              <th>{t('th_status')}</th>
              <th>{t('th_actions')}</th>
            </tr>
          </thead>
          <tbody>
            {loading ? (
              <tr><td colSpan={7}>{t('loading_cases')}</td></tr>
            ) : pagedCases.length === 0 ? (
              <tr><td colSpan={7}>{t('no_cases_filter')}</td></tr>
            ) : (
              pagedCases.map((c) => (
                <tr key={c.id}>
                  <td><code>{c.tracking_code || `#${c.report_id}`}</code></td>
                  <td>{c.crimetype}</td>
                  <td>{c.suspects || '—'}</td>
                  <td>{c.culprit || '—'}</td>
                  <td>
                    {c.notes?.length || 0} note(s) · {(c.images?.length || 0) + (c.videos?.length || 0)} file(s)
                  </td>
                  <td>
                    <span className={`badge ${c.confirmed ? 'badge-resolved' : c.escalated ? 'badge-rejected' : 'badge-pending'}`}>
                      {c.confirmed ? 'Confirmed' : c.escalated ? 'Escalated' : 'In Progress'}
                    </span>
                  </td>
                  <td className="actions-row">
                    <button
                      type="button"
                      className="btn btn-secondary btn-sm"
                      onClick={() => setViewingCase({
                        id: c.report_id,
                        tracking_code: c.tracking_code,
                        crimetype: c.crimetype,
                        regionname: c.regionname,
                        status: c.confirmed ? 'Resolved' : 'Taken',
                        reportdate: c.reportdate,
                        assignedpolice_username: c.officer,
                        assigned_by_username: c.chiefofficer,
                        description: c.casedescription,
                        images: c.images,
                        videos: c.videos,
                        notes: c.notes,
                      })}
                    >
                      Inspect
                    </button>
                    <button type="button" className="btn btn-primary btn-sm" onClick={() => openEditor(c)}>
                      {t('workspace')}
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
      <PaginationBar pagination={casesPagination} onPageChange={setPage} />

      {editingCase && (
        <div className="modal-backdrop">
          <div className="modal" style={{ maxWidth: 680 }}>
            <div className="modal-header">
              <h3>
                Case Workspace — {editingCase.tracking_code || `#${editingCase.id}`}
              </h3>
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => setEditingCase(null)}>
                Close
              </button>
            </div>

            <div className="tabs-bar" style={{ marginBottom: '1rem' }}>
              <button
                type="button"
                className={`tab-btn ${modalTab === 'details' ? 'active' : ''}`}
                onClick={() => setModalTab('details')}
              >
                Update Details
              </button>
              <button
                type="button"
                className={`tab-btn ${modalTab === 'notes' ? 'active' : ''}`}
                onClick={() => setModalTab('notes')}
              >
                Notes ({editingCase.notes?.length || 0})
              </button>
              <button
                type="button"
                className={`tab-btn ${modalTab === 'escalate' ? 'active' : ''}`}
                onClick={() => setModalTab('escalate')}
              >
                Escalate
              </button>
            </div>

            {modalTab === 'details' && (
              <form onSubmit={handleUpdate} className="form-grid">
                <div className="grid-2">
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
            )}

            {modalTab === 'notes' && (
              <div>
                <h4 style={{ margin: '0 0 0.5rem' }}>Investigation Notes ({editingCase.notes?.length || 0})</h4>
                {editingCase.notes?.length > 0 ? (
                  <ul style={{ paddingLeft: '1.1rem', margin: '0 0 0.85rem', fontSize: '0.9rem' }}>
                    {editingCase.notes.map((n) => (
                      <li key={n.id} style={{ marginBottom: '0.45rem' }}>
                        <strong>{n.author}</strong> ({formatDateTime(n.created_at)}): {n.note}
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="muted">No investigation notes recorded yet.</p>
                )}
                <form onSubmit={handleAddNote} className="actions-row">
                  <input
                    type="text"
                    className="form-control"
                    placeholder="Add timestamped investigation note..."
                    value={newNote}
                    onChange={(e) => setNewNote(e.target.value)}
                    style={{ flex: '1 1 240px' }}
                  />
                  <button type="submit" className="btn btn-primary btn-sm">Add Note</button>
                </form>
              </div>
            )}

            {modalTab === 'escalate' && (
              <div>
                <h4 style={{ margin: '0 0 0.5rem' }}>Escalate / Request Supervisor Backup</h4>
                {editingCase.escalated ? (
                  <div className="alert alert-warning" style={{ marginBottom: 0 }}>
                    Escalated: {editingCase.escalation_reason}
                  </div>
                ) : (
                  <form onSubmit={handleEscalate} className="form-grid">
                    <textarea
                      rows={3}
                      className="form-control"
                      placeholder="Reason for escalation or backup..."
                      value={escalateReason}
                      onChange={(e) => setEscalateReason(e.target.value)}
                    />
                    <button type="submit" className="btn btn-danger btn-sm">Escalate Case</button>
                  </form>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      <ReportDetailModal report={viewingCase} onClose={() => setViewingCase(null)} />
    </div>
  );
}
