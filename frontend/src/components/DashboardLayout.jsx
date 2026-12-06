import { NavLink } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { usePreferences } from '../context/PreferencesContext';
import {
  ActivityIcon,
  BriefcaseIcon,
  CheckSquareIcon,
  DashboardIcon,
  FileTextIcon,
  MessageIcon,
  SettingsIcon,
  UserIcon,
  UsersIcon,
} from './Icons';

export default function DashboardLayout({ children }) {
  const { isLowerOfficer, isHigherOfficer, isAdmin } = useAuth();
  const { t } = usePreferences();

  return (
    <div className="dashboard-shell">
      <aside className="sidebar" aria-label="Role Navigation">
        <nav className="sidebar-nav">
          {isLowerOfficer && (
            <>
              <div className="sidebar-section">{t('sec_officer')}</div>
              <NavLink to="/officer/dashboard" className={({ isActive }) => `sidebar-link ${isActive ? 'active' : ''}`}>
                <DashboardIcon /> {t('nav_dashboard')}
              </NavLink>
              <NavLink to="/officer/regional-reports" className={({ isActive }) => `sidebar-link ${isActive ? 'active' : ''}`}>
                <FileTextIcon /> {t('nav_regional_reports')}
              </NavLink>
              <NavLink to="/officer/assigned-cases" className={({ isActive }) => `sidebar-link ${isActive ? 'active' : ''}`}>
                <CheckSquareIcon /> {t('nav_assigned_cases')}
              </NavLink>
              <NavLink to="/officer/manage-cases" className={({ isActive }) => `sidebar-link ${isActive ? 'active' : ''}`}>
                <BriefcaseIcon /> {t('nav_manage_cases')}
              </NavLink>
            </>
          )}

          {isHigherOfficer && (
            <>
              <div className="sidebar-section">{t('sec_supervisor')}</div>
              <NavLink to="/supervisor/dashboard" className={({ isActive }) => `sidebar-link ${isActive ? 'active' : ''}`}>
                <DashboardIcon /> {t('nav_dashboard')}
              </NavLink>
              <NavLink to="/supervisor/regional-reports" className={({ isActive }) => `sidebar-link ${isActive ? 'active' : ''}`}>
                <FileTextIcon /> {t('nav_assign_cases')}
              </NavLink>
              <NavLink to="/supervisor/requests" className={({ isActive }) => `sidebar-link ${isActive ? 'active' : ''}`}>
                <CheckSquareIcon /> {t('nav_change_requests')}
              </NavLink>
            </>
          )}

          {isAdmin && (
            <>
              <div className="sidebar-section">{t('sec_admin')}</div>
              <NavLink to="/portal-admin/dashboard" className={({ isActive }) => `sidebar-link ${isActive ? 'active' : ''}`}>
                <DashboardIcon /> {t('nav_dashboard')}
              </NavLink>
              <NavLink to="/portal-admin/reports" className={({ isActive }) => `sidebar-link ${isActive ? 'active' : ''}`}>
                <FileTextIcon /> {t('nav_all_reports')}
              </NavLink>
              <NavLink to="/portal-admin/users" className={({ isActive }) => `sidebar-link ${isActive ? 'active' : ''}`}>
                <UsersIcon /> {t('nav_user_management')}
              </NavLink>
              <NavLink to="/portal-admin/requests" className={({ isActive }) => `sidebar-link ${isActive ? 'active' : ''}`}>
                <CheckSquareIcon /> {t('nav_final_approvals')}
              </NavLink>
              <NavLink to="/portal-admin/feedback" className={({ isActive }) => `sidebar-link ${isActive ? 'active' : ''}`}>
                <MessageIcon /> {t('nav_feedback_inbox')}
              </NavLink>
              <NavLink to="/portal-admin/audit-logs" className={({ isActive }) => `sidebar-link ${isActive ? 'active' : ''}`}>
                <ActivityIcon /> {t('nav_audit_logs')}
              </NavLink>
            </>
          )}

          <div className="sidebar-section">{t('sec_tools')}</div>
          <NavLink to="/track-report" className={({ isActive }) => `sidebar-link ${isActive ? 'active' : ''}`}>
            <FileTextIcon /> {t('nav_track_report')}
          </NavLink>
        </nav>

        <div className="sidebar-footer">
          <NavLink to="/profile" className={({ isActive }) => `sidebar-link ${isActive ? 'active' : ''}`}>
            <UserIcon /> {t('nav_profile')}
          </NavLink>
          <NavLink to="/settings" className={({ isActive }) => `sidebar-link ${isActive ? 'active' : ''}`}>
            <SettingsIcon /> {t('nav_settings')}
          </NavLink>
        </div>
      </aside>

      <div className="dashboard-main">{children}</div>
    </div>
  );
}
