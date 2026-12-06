import { useState } from 'react';
import { Link } from 'react-router-dom';
import { apiRequest } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { usePreferences } from '../context/PreferencesContext';
import { useToast } from '../context/ToastContext';
import DashboardSummary from '../components/DashboardSummary';
import { CheckSquareIcon, FileTextIcon } from '../components/Icons';

const DUTY_OPTIONS = [
  { value: 'On Duty', key: 'duty_on_duty' },
  { value: 'On Patrol', key: 'duty_on_patrol' },
  { value: 'Off Duty', key: 'duty_off_duty' },
];

export default function SupervisorDashboardPage() {
  const { user, refreshUser } = useAuth();
  const { t } = usePreferences();
  const { addToast } = useToast();
  const [updatingDuty, setUpdatingDuty] = useState(false);

  const handleDutyChange = async (statusVal) => {
    setUpdatingDuty(true);
    try {
      const res = await apiRequest('/api/profile/duty-status/', {
        method: 'POST',
        body: { duty_status: statusVal },
      });
      await refreshUser();
      addToast(res.message, 'success');
    } catch (err) {
      addToast(err.message, 'error');
    } finally {
      setUpdatingDuty(false);
    }
  };

  return (
    <div className="container">
      <div className="page-header">
        <div>
          <h1>{t('supervisor_dashboard')}</h1>
          <span className="rank-pill" style={{ marginTop: '0.4rem' }}>
            {user?.rank} — {user?.state || 'Unassigned'}
          </span>
        </div>

        <div className="actions-row" aria-label="Duty Status">
          {DUTY_OPTIONS.map((opt) => (
            <button
              key={opt.value}
              type="button"
              disabled={updatingDuty}
              className={`btn btn-sm ${(user?.duty_status || 'On Duty') === opt.value ? 'btn-primary' : 'btn-secondary'}`}
              onClick={() => handleDutyChange(opt.value)}
            >
              {t(opt.key)}
            </button>
          ))}
        </div>
      </div>

      <DashboardSummary />

      <div className="grid-3">
        <div className="card card-interactive">
          <div className="card-icon"><FileTextIcon size={20} /></div>
          <h3>{t('nav_assign_cases')}</h3>
          <p className="muted">{t('card_assign_cases_desc')}</p>
          <Link to="/supervisor/regional-reports" className="btn btn-primary btn-sm">
            {t('assign_cases')}
          </Link>
        </div>
        <div className="card card-interactive">
          <div className="card-icon"><CheckSquareIcon size={20} /></div>
          <h3>{t('nav_change_requests')}</h3>
          <p className="muted">{t('card_change_requests_desc')}</p>
          <Link to="/supervisor/requests" className="btn btn-primary btn-sm">
            {t('review_requests')}
          </Link>
        </div>
      </div>
    </div>
  );
}
