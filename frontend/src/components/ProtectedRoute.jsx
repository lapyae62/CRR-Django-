import { Navigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';

export default function ProtectedRoute({ allowedRanks, children }) {
  const { user, loading } = useAuth();

  if (loading) {
    return (
      <div className="container">
        <div className="card">Loading session...</div>
      </div>
    );
  }

  if (!user) {
    return <Navigate to="/login" replace />;
  }

  if (allowedRanks && !allowedRanks.includes(user.rank) && !user.is_superuser) {
    return (
      <div className="container">
        <div className="alert alert-error">
          Unauthorized: your rank ({user.rank || 'None'}) does not have access to this page.
        </div>
      </div>
    );
  }

  return children;
}
