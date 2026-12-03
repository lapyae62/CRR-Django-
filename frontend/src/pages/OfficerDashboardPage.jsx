import { Link } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';

export default function OfficerDashboardPage() {
  const { user } = useAuth();

  return (
    <div className="container">
      <div className="page-header">
        <h1>Officer Dashboard</h1>
        <span className="rank-pill">{user?.rank} — {user?.state || 'Unassigned'}</span>
      </div>

      <div className="grid-3">
        <div className="card">
          <h3>Regional Reports</h3>
          <p className="muted">View all crime reports filed in {user?.state || 'your region'}.</p>
          <Link to="/officer/regional-reports" className="btn btn-primary btn-sm">
            View Reports
          </Link>
        </div>
        <div className="card">
          <h3>Assigned Cases</h3>
          <p className="muted">Accept cases assigned to you by your regional supervisor.</p>
          <Link to="/officer/assigned-cases" className="btn btn-primary btn-sm">
            Open Assigned Cases
          </Link>
        </div>
        <div className="card">
          <h3>Manage Cases</h3>
          <p className="muted">Update suspects, culprits, case notes, and upload evidence.</p>
          <Link to="/officer/manage-cases" className="btn btn-primary btn-sm">
            Manage Active Cases
          </Link>
        </div>
      </div>
    </div>
  );
}
