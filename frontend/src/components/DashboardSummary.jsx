import { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { apiRequest } from '../api/client';
import { usePreferences } from '../context/PreferencesContext';
import { useToast } from '../context/ToastContext';
import {
  ActivityIcon,
  AlertTriangleIcon,
  BriefcaseIcon,
  CheckCircleIcon,
  ClockIcon,
  FileTextIcon,
  UsersIcon,
} from './Icons';

const STATUS_COLORS = {
  Pending: '#d97706',
  Assigned: '#2563eb',
  Taken: '#4f46e5',
  Resolved: '#059669',
};

const PALETTE = ['#2563eb', '#059669', '#d97706', '#4f46e5', '#dc2626', '#0891b2'];

function getKpiIcon(label) {
  const lower = (label || '').toLowerCase();
  if (lower.includes('escalated')) return <AlertTriangleIcon size={17} />;
  if (lower.includes('resolved')) return <CheckCircleIcon size={17} />;
  if (lower.includes('pending') || lower.includes('unassigned')) return <ClockIcon size={17} />;
  if (lower.includes('officer') || lower.includes('personnel')) return <UsersIcon size={17} />;
  if (lower.includes('active')) return <BriefcaseIcon size={17} />;
  if (lower.includes('report')) return <FileTextIcon size={17} />;
  return <ActivityIcon size={17} />;
}

function DonutChart({ items, labelKey, countKey = 'count', centerLabel = 'Total' }) {
  const total = items.reduce((acc, item) => acc + (item[countKey] || 0), 0);
  if (total === 0) return null;

  const radius = 48;
  const circumference = 2 * Math.PI * radius;
  const segments = items.reduce((acc, item, idx) => {
    const val = item[countKey] || 0;
    const dash = (val / total) * circumference;
    const prevOffset = acc.length > 0 ? acc[acc.length - 1].nextOffset : 0;
    acc.push({
      key: item[labelKey] || idx,
      dash,
      offset: prevOffset,
      nextOffset: prevOffset + dash,
      color: PALETTE[idx % PALETTE.length],
    });
    return acc;
  }, []);

  return (
    <div className="donut-wrap">
      <svg viewBox="0 0 120 120" className="donut-svg" role="img" aria-label={centerLabel}>
        <circle cx="60" cy="60" r={radius} fill="none" stroke="var(--border)" strokeWidth="14" />
        {segments.map((seg) => (
          <circle
            key={seg.key}
            cx="60"
            cy="60"
            r={radius}
            fill="none"
            stroke={seg.color}
            strokeWidth="14"
            strokeDasharray={`${seg.dash} ${circumference - seg.dash}`}
            strokeDashoffset={-seg.offset}
            transform="rotate(-90 60 60)"
          />
        ))}
        <text x="60" y="57" textAnchor="middle" fill="var(--text)" fontSize="18" fontWeight="700">
          {total}
        </text>
        <text x="60" y="72" textAnchor="middle" fill="var(--muted)" fontSize="9" fontWeight="600">
          {centerLabel}
        </text>
      </svg>

      <div className="donut-legend">
        {items.map((item, idx) => (
          <div key={item[labelKey] || idx} className="legend-item">
            <span style={{ display: 'inline-flex', alignItems: 'center' }}>
              <span className="legend-dot" style={{ background: PALETTE[idx % PALETTE.length] }} />
              {item[labelKey] || 'Unset'}
            </span>
            <strong>{item[countKey]}</strong>
          </div>
        ))}
      </div>
    </div>
  );
}

export default function DashboardSummary() {
  const [summary, setSummary] = useState(null);
  const [reassignCase, setReassignCase] = useState(null);
  const [targetOfficerId, setTargetOfficerId] = useState('');
  const { formatDateTime, t } = usePreferences();
  const { addToast } = useToast();

  const loadSummary = useCallback(() => {
    let active = true;
    apiRequest('/api/dashboard/summary/')
      .then((data) => {
        if (active) setSummary(data);
      })
      .catch(() => {});
    return () => { active = false; };
  }, []);

  useEffect(() => loadSummary(), [loadSummary]);

  if (!summary) return null;

  const maxCrime = Math.max(1, ...(summary.by_crime_type || []).map((c) => c.count));
  const totalCrime = (summary.by_crime_type || []).reduce((acc, c) => acc + c.count, 0);
  const totalStatus = (summary.by_status || []).reduce((acc, s) => acc + s.count, 0);
  const maxRegion = Math.max(1, ...(summary.by_region || []).map((r) => r.count));

  const eligibleRoster = (summary.station_roster || []).filter((o) => o.duty_status !== 'Off Duty');
  const rosterDutyItems = summary.station_roster?.length
    ? Object.entries(
        summary.station_roster.reduce((acc, o) => {
          const st = o.duty_status || 'On Duty';
          acc[st] = (acc[st] || 0) + 1;
          return acc;
        }, {})
      ).map(([status, count]) => ({ status, count }))
    : [];

  const handleReassignSubmit = async (e) => {
    e.preventDefault();
    if (!reassignCase || !targetOfficerId) return;
    try {
      const res = await apiRequest('/api/supervisor/reassign-case/', {
        method: 'POST',
        body: { case_id: reassignCase.id, officer_id: targetOfficerId },
      });
      addToast(res.message, 'success');
      setReassignCase(null);
      setTargetOfficerId('');
      loadSummary();
    } catch (err) {
      addToast(err.message, 'error');
    }
  };

  return (
    <div style={{ marginBottom: '1.5rem' }}>
      <div className="kpi-grid">
        {(summary.kpis || []).map((kpi) => (
          <div key={kpi.label} className="kpi-card">
            <div className="kpi-header">
              <span className="kpi-label">{t(kpi.label)}</span>
              <span className="kpi-icon">{getKpiIcon(kpi.label)}</span>
            </div>
            <div className="kpi-value">{kpi.value}</div>
          </div>
        ))}
      </div>

      {(summary.by_crime_type?.length > 0 || summary.by_status?.length > 0) && (
        <div className="grid-2" style={{ marginTop: '1rem' }}>
          {summary.by_crime_type?.length > 0 && (
            <div className="card">
              <h3 style={{ marginBottom: '0.85rem' }}>{t('incident_by_type')}</h3>
              <div className="bar-chart">
                {summary.by_crime_type.map((item) => {
                  const share = totalCrime > 0 ? Math.round((item.count / totalCrime) * 100) : 0;
                  return (
                    <div key={item.crimetype} className="bar-row">
                      <span className="bar-label">{item.crimetype}</span>
                      <div className="bar-track">
                        <div
                          className="bar-fill"
                          style={{ width: `${Math.round((item.count / maxCrime) * 100)}%` }}
                        />
                      </div>
                      <span className="bar-count" title={`${share}%`}>
                        {item.count}
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {summary.by_status?.length > 0 && (
            <div className="card">
              <h3 style={{ marginBottom: '0.85rem' }}>{t('case_status_dist')}</h3>
              <div className="stacked-bar" role="img" aria-label={t('case_status_dist')}>
                {summary.by_status.map((item) => {
                  const pct = totalStatus > 0 ? (item.count / totalStatus) * 100 : 0;
                  return (
                    <div
                      key={item.status}
                      className="stacked-seg"
                      title={`${t(item.status)}: ${item.count}`}
                      style={{
                        width: `${pct}%`,
                        background: STATUS_COLORS[item.status] || '#64748b',
                      }}
                    />
                  );
                })}
              </div>
              <div className="stacked-legend">
                {summary.by_status.map((item) => {
                  const pct = totalStatus > 0 ? Math.round((item.count / totalStatus) * 100) : 0;
                  return (
                    <div key={item.status} className="legend-item">
                      <span style={{ display: 'inline-flex', alignItems: 'center' }}>
                        <span
                          className="legend-dot"
                          style={{ background: STATUS_COLORS[item.status] || '#64748b' }}
                        />
                        {t(item.status)}
                      </span>
                      <strong>
                        {item.count} <span className="muted" style={{ fontSize: '0.75rem' }}>({pct}%)</span>
                      </strong>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      )}

      {(summary.personnel_by_rank?.length > 0 || summary.personnel_by_duty?.length > 0 || rosterDutyItems.length > 0) && (
        <div className="grid-2" style={{ marginTop: '1rem' }}>
          {summary.personnel_by_rank?.length > 0 && (
            <div className="card">
              <h3 style={{ marginBottom: '0.85rem' }}>{t('personnel_by_rank')}</h3>
              <DonutChart items={summary.personnel_by_rank} labelKey="rank" centerLabel="Personnel" />
            </div>
          )}
          {summary.personnel_by_duty?.length > 0 && (
            <div className="card">
              <h3 style={{ marginBottom: '0.85rem' }}>{t('force_duty_readiness')}</h3>
              <DonutChart items={summary.personnel_by_duty} labelKey="duty_status" centerLabel="Duty" />
            </div>
          )}
          {rosterDutyItems.length > 0 && !summary.personnel_by_duty?.length && (
            <div className="card">
              <h3 style={{ marginBottom: '0.85rem' }}>{t('station_duty_readiness')}</h3>
              <DonutChart items={rosterDutyItems} labelKey="status" centerLabel="Officers" />
            </div>
          )}
        </div>
      )}

      {summary.by_region?.length > 0 && (
        <div className="card" style={{ marginTop: '1rem' }}>
          <h3 style={{ marginBottom: '0.85rem' }}>{t('reports_by_region')}</h3>
          <div className="bar-chart">
            {summary.by_region.map((item) => (
              <div key={item.regionname} className="bar-row">
                <span className="bar-label">{item.regionname}</span>
                <div className="bar-track">
                  <div className="bar-fill" style={{ width: `${Math.round((item.count / maxRegion) * 100)}%` }} />
                </div>
                <span className="bar-count">{item.count}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {summary.recent_audit_logs?.length > 0 && (
        <div className="card" style={{ marginTop: '1rem' }}>
          <div className="modal-header" style={{ marginBottom: '0.85rem' }}>
            <h3 style={{ margin: 0 }}>{t('recent_audit_activity')}</h3>
            <Link to="/portal-admin/audit-logs" className="btn btn-secondary btn-sm">
              {t('audit_logs')}
            </Link>
          </div>
          <div className="table-wrap" style={{ boxShadow: 'none' }}>
            <table>
              <thead>
                <tr>
                  <th>{t('th_timestamp')}</th>
                  <th>{t('th_actor')}</th>
                  <th>{t('th_action')}</th>
                  <th>{t('th_details')}</th>
                </tr>
              </thead>
              <tbody>
                {summary.recent_audit_logs.map((log) => (
                  <tr key={log.id}>
                    <td>{formatDateTime(log.created_at)}</td>
                    <td>{log.actor}</td>
                    <td><code>{log.action}</code></td>
                    <td className="muted">{log.details || '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {summary.escalated_cases?.length > 0 && (
        <div className="card" style={{ marginTop: '1rem', borderColor: 'rgba(220, 38, 38, 0.35)' }}>
          <h3 style={{ marginBottom: '0.85rem' }}>{t('escalated_cases_queue')}</h3>
          <div className="table-wrap" style={{ boxShadow: 'none' }}>
            <table>
              <thead>
                <tr>
                  <th>{t('th_tracking_code')}</th>
                  <th>{t('th_crime_type')}</th>
                  <th>Officer</th>
                  <th>{t('escalation_reason')}</th>
                  <th>{t('th_actions')}</th>
                </tr>
              </thead>
              <tbody>
                {summary.escalated_cases.map((c) => (
                  <tr key={c.id}>
                    <td><code>{c.tracking_code || `#${c.report_id}`}</code></td>
                    <td>{c.crimetype}</td>
                    <td>{c.officer}</td>
                    <td>{c.escalation_reason || '—'}</td>
                    <td>
                      <button
                        type="button"
                        className="btn btn-primary btn-sm"
                        onClick={() => {
                          setReassignCase(c);
                          const first = eligibleRoster.find((o) => o.username !== c.officer) || eligibleRoster[0];
                          setTargetOfficerId(first ? String(first.id) : '');
                        }}
                      >
                        {t('reassign')}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {summary.station_roster?.length > 0 && (
        <div className="card" style={{ marginTop: '1rem' }}>
          <h3 style={{ marginBottom: '0.85rem' }}>{t('station_roster')}</h3>
          <div className="table-wrap" style={{ boxShadow: 'none' }}>
            <table>
              <thead>
                <tr>
                  <th>Officer</th>
                  <th>Rank</th>
                  <th>{t('duty_status')}</th>
                  <th>{t('active_caseload')}</th>
                </tr>
              </thead>
              <tbody>
                {summary.station_roster.map((o) => (
                  <tr key={o.id}>
                    <td><strong>{o.username}</strong></td>
                    <td>{o.rank}</td>
                    <td>
                      <span
                        className={`badge ${
                          o.duty_status === 'Off Duty'
                            ? 'badge-rejected'
                            : o.duty_status === 'On Patrol'
                              ? 'badge-assigned'
                              : 'badge-resolved'
                        }`}
                      >
                        {o.duty_status || 'On Duty'}
                      </span>
                    </td>
                    <td>{o.active_cases_count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {summary.active_cases?.length > 0 && (
        <div className="card" style={{ marginTop: '1rem' }}>
          <div className="modal-header" style={{ marginBottom: '0.85rem' }}>
            <h3 style={{ margin: 0 }}>{t('active_case_queue')}</h3>
            <Link to="/officer/manage-cases" className="btn btn-secondary btn-sm">
              {t('open_full_workspace')}
            </Link>
          </div>
          <div className="table-wrap" style={{ boxShadow: 'none' }}>
            <table>
              <thead>
                <tr>
                  <th>{t('th_tracking_code')}</th>
                  <th>{t('th_crime_type')}</th>
                  <th>{t('th_suspects')}</th>
                  <th>{t('th_notes_evidence')}</th>
                  <th>{t('th_status')}</th>
                </tr>
              </thead>
              <tbody>
                {summary.active_cases.map((c) => (
                  <tr key={c.id}>
                    <td><code>{c.tracking_code || `#${c.report_id}`}</code></td>
                    <td>{c.crimetype}</td>
                    <td>{c.suspects || 'Unidentified'}</td>
                    <td className="muted" style={{ fontSize: '0.82rem' }}>
                      {c.notes?.length || 0} note(s) · {(c.images?.length || 0) + (c.videos?.length || 0)} file(s)
                    </td>
                    <td>
                      <span className={`badge ${c.escalated ? 'badge-rejected' : 'badge-taken'}`}>
                        {c.escalated ? t('Escalated') : t('In Progress')}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {reassignCase && (
        <div className="modal-backdrop">
          <div className="modal">
            <div className="modal-header">
              <h3>{t('reassign_case')} {reassignCase.tracking_code || `#${reassignCase.id}`}</h3>
              <button type="button" className="btn btn-secondary btn-sm" onClick={() => setReassignCase(null)}>
                {t('close')}
              </button>
            </div>
            <form onSubmit={handleReassignSubmit} className="form-grid">
              <div className="form-group">
                <label>Select On-Duty Officer</label>
                <select
                  className="form-control"
                  value={targetOfficerId}
                  onChange={(e) => setTargetOfficerId(e.target.value)}
                  required
                >
                  {eligibleRoster.length === 0 ? (
                    <option value="">No eligible on-duty officers</option>
                  ) : (
                    eligibleRoster.map((o) => (
                      <option key={o.id} value={o.id}>
                        {o.username} ({o.rank}) — {o.duty_status} · {o.active_cases_count} active
                      </option>
                    ))
                  )}
                </select>
              </div>
              <button type="submit" className="btn btn-primary" disabled={eligibleRoster.length === 0}>
                {t('confirm_reassignment')}
              </button>
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
