import { Link } from 'react-router-dom';
import { usePreferences } from '../context/PreferencesContext';
import DashboardSummary from '../components/DashboardSummary';
import { CheckSquareIcon, FileTextIcon, UsersIcon } from '../components/Icons';

export default function AdminDashboardPage() {
  const { t } = usePreferences();

  return (
    <div className="container">
      <div className="page-header">
        <h1>{t('admin_dashboard')}</h1>
      </div>

      <DashboardSummary />

      <div className="grid-3">
        <div className="card card-interactive">
          <div className="card-icon"><FileTextIcon size={20} /></div>
          <h3>{t('nav_all_reports')}</h3>
          <p className="muted">{t('card_all_reports_desc')}</p>
          <Link to="/portal-admin/reports" className="btn btn-primary btn-sm">
            {t('view_reports')}
          </Link>
        </div>
        <div className="card card-interactive">
          <div className="card-icon"><UsersIcon size={20} /></div>
          <h3>{t('nav_user_management')}</h3>
          <p className="muted">{t('card_user_mgmt_desc')}</p>
          <Link to="/portal-admin/users" className="btn btn-primary btn-sm">
            {t('manage_users')}
          </Link>
        </div>
        <div className="card card-interactive">
          <div className="card-icon"><CheckSquareIcon size={20} /></div>
          <h3>{t('nav_final_approvals')}</h3>
          <p className="muted">{t('card_final_approvals_desc')}</p>
          <div className="actions-row">
            <Link to="/portal-admin/requests" className="btn btn-primary btn-sm">
              {t('approvals')}
            </Link>
            <Link to="/portal-admin/feedback" className="btn btn-secondary btn-sm">
              {t('feedback')}
            </Link>
            <Link to="/portal-admin/audit-logs" className="btn btn-secondary btn-sm">
              {t('audit_logs')}
            </Link>
          </div>
        </div>
      </div>
    </div>
  );
}
