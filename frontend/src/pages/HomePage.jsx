import { Link } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';

export default function HomePage() {
  const { user, isLowerOfficer, isHigherOfficer, isAdmin } = useAuth();

  return (
    <div className="container">
      <section className="hero">
        <h1>Crime Report &amp; Record System</h1>
        <p>
          A unified law enforcement platform for public crime reporting, regional case assignment,
          evidence tracking, and rank/transfer request approvals.
        </p>
        <div className="actions-row">
          <Link to="/report-crime" className="btn btn-primary">
            Submit a Crime Report
          </Link>
          {!user && (
            <Link to="/login" className="btn btn-secondary">
              Personnel Sign In
            </Link>
          )}
          {isLowerOfficer && (
            <Link to="/officer/dashboard" className="btn btn-secondary">
              Go to Officer Dashboard
            </Link>
          )}
          {isHigherOfficer && (
            <Link to="/supervisor/dashboard" className="btn btn-secondary">
              Go to Supervisor Dashboard
            </Link>
          )}
          {isAdmin && (
            <Link to="/portal-admin/reports" className="btn btn-secondary">
              Go to Admin Console
            </Link>
          )}
        </div>
      </section>

      <div className="grid-3">
        <div className="card">
          <h3>Public Crime Reporting</h3>
          <p className="muted">
            Citizens can submit regional incident reports with validated image and video evidence
            directly into the system.
          </p>
        </div>
        <div className="card">
          <h3>Case Assignment &amp; Tracking</h3>
          <p className="muted">
            Superintendents and Director Generals assign regional reports to station officers, who
            manage suspects, culprits, and evidence.
          </p>
        </div>
        <div className="card">
          <h3>Transfer &amp; Rank Approvals</h3>
          <p className="muted">
            Officers can request station transfers or rank promotions with two-tier supervisor and
            administrator oversight.
          </p>
        </div>
      </div>
    </div>
  );
}
