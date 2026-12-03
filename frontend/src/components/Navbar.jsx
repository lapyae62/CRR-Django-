import { Link, NavLink, useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';

export default function Navbar() {
  const { user, logout, isLowerOfficer, isHigherOfficer, isAdmin } = useAuth();
  const navigate = useNavigate();

  const handleLogout = async () => {
    await logout();
    navigate('/');
  };

  return (
    <header className="navbar">
      <div className="navbar-inner">
        <Link to="/" className="brand">
          <span>CRR System</span>
        </Link>

        <nav className="nav-links">
          <NavLink to="/" end className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}>
            Home
          </NavLink>
          <NavLink to="/report-crime" className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}>
            Report Crime
          </NavLink>
          <NavLink to="/about" className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}>
            About
          </NavLink>
          <NavLink to="/contact" className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}>
            Contact
          </NavLink>

          {isLowerOfficer && (
            <>
              <NavLink to="/officer/dashboard" className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}>
                Dashboard
              </NavLink>
              <NavLink to="/officer/regional-reports" className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}>
                Regional Reports
              </NavLink>
              <NavLink to="/officer/assigned-cases" className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}>
                Assigned Cases
              </NavLink>
              <NavLink to="/officer/manage-cases" className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}>
                Manage Cases
              </NavLink>
              <NavLink to="/profile" className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}>
                Profile
              </NavLink>
            </>
          )}

          {isHigherOfficer && (
            <>
              <NavLink to="/supervisor/dashboard" className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}>
                Dashboard
              </NavLink>
              <NavLink to="/supervisor/regional-reports" className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}>
                Assign Cases
              </NavLink>
              <NavLink to="/supervisor/requests" className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}>
                Change Requests
              </NavLink>
              <NavLink to="/profile" className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}>
                Profile
              </NavLink>
            </>
          )}

          {isAdmin && (
            <>
              <NavLink to="/portal-admin/reports" className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}>
                All Reports
              </NavLink>
              <NavLink to="/portal-admin/users" className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}>
                Users
              </NavLink>
              <NavLink to="/portal-admin/requests" className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}>
                Approvals
              </NavLink>
              <NavLink to="/portal-admin/feedback" className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}>
                Feedback
              </NavLink>
              <NavLink to="/portal-admin/audit-logs" className={({ isActive }) => `nav-link ${isActive ? 'active' : ''}`}>
                Audit Logs
              </NavLink>
            </>
          )}
        </nav>

        <div className="nav-user">
          {user ? (
            <>
              <span className="rank-pill">
                {user.username} ({user.rank || 'User'})
              </span>
              <button type="button" className="btn btn-secondary btn-sm" onClick={handleLogout}>
                Logout
              </button>
            </>
          ) : (
            <Link to="/login" className="btn btn-primary btn-sm">
              Officer Login
            </Link>
          )}
        </div>
      </div>
    </header>
  );
}
