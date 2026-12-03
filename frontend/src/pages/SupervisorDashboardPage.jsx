import { Link } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';

export default function SupervisorDashboardPage() {
  const { user } = useAuth();

  return (
    <div className="container">
      <div className="page-header">
        <h1>Supervisor Dashboard</h1>
        <span className="rank-pill">{user?.rank} — {user?.state || 'Unassigned'}</span>
      </div>

      <div className="grid-3">
        <div className="card">
          <h3>Assign Regional Reports</h3>
          <p className="muted">Review unassigned reports in {user?.state || 'your state'} and assign officers.</p>
          <Link to="/supervisor/regional-reports" className="btn btn-primary btn-sm">
            Assign Cases
          </Link>
        </div>
        <div className="card">
          <h3>Status Change Requests</h3>
          <p className="muted">Review pending rank and station transfer requests from your station.</p>
          <Link to="/supervisor/requests" className="btn btn-primary btn-sm">
            Review Requests
          </Link>
        </div>
        <div className="card">
          <h3>My Profile</h3>
          <p className="muted">View your credentials or submit your own rank/transfer request.</p>
          <Link to="/profile" className="btn btn-primary btn-sm">
            Open Profile
          </Link>
        </div>
      </div>
    </div>
  );
}
