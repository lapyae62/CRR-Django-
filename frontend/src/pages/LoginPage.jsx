import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { useAuth } from '../context/AuthContext';
import { apiRequest } from '../api/client';
import { HIGHER_RANKS, LOWER_RANKS } from '../constants/regions';
import { ShieldIcon } from '../components/Icons';

export default function LoginPage() {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [requires2FA, setRequires2FA] = useState(false);
  const [otpCode, setOtpCode] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [showReset, setShowReset] = useState(false);
  const [resetEmail, setResetEmail] = useState('');
  const [resetMsg, setResetMsg] = useState('');
  const { login, verify2FA } = useAuth();
  const navigate = useNavigate();

  const redirectByRole = (user) => {
    if (LOWER_RANKS.includes(user.rank)) {
      navigate('/officer/dashboard');
    } else if (HIGHER_RANKS.includes(user.rank)) {
      navigate('/supervisor/dashboard');
    } else if (user.rank === 'Admin' || user.is_superuser) {
      navigate('/portal-admin/dashboard');
    } else {
      navigate('/');
    }
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      const result = await login(username, password);
      if (result?.requires_2fa) {
        setRequires2FA(true);
      } else {
        redirectByRole(result);
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  };

  const handleVerify2FA = async (e) => {
    e.preventDefault();
    setError('');
    setSubmitting(true);
    try {
      const user = await verify2FA(otpCode);
      redirectByRole(user);
    } catch (err) {
      setError(err.message);
    } finally {
      setSubmitting(false);
    }
  };

  const handleReset = async (e) => {
    e.preventDefault();
    setError('');
    setResetMsg('');
    try {
      const res = await apiRequest('/api/auth/password-reset/', {
        method: 'POST',
        body: { email: resetEmail },
      });
      setResetMsg(res.message);
      setResetEmail('');
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <div className="container">
      <div className="card" style={{ maxWidth: 440, margin: '2.5rem auto' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '0.75rem', marginBottom: '0.75rem' }}>
          <span className="brand-icon" style={{ width: 40, height: 40 }}>
            <ShieldIcon size={20} />
          </span>
          <div>
            <h1 style={{ margin: 0, fontSize: '1.45rem' }}>
              {requires2FA ? 'Two-Factor Verification' : 'Personnel Sign In'}
            </h1>
            <p className="muted" style={{ margin: 0 }}>
              {requires2FA ? 'Enter the 6-digit code from your authenticator app' : 'Access your department workspace'}
            </p>
          </div>
        </div>

        {error && <div className="alert alert-error">{error}</div>}

        {requires2FA ? (
          <form onSubmit={handleVerify2FA} className="form-grid" style={{ marginTop: '1.25rem' }}>
            <div className="form-group">
              <label htmlFor="login-otp">Authenticator Code</label>
              <input
                id="login-otp"
                type="text"
                inputMode="numeric"
                maxLength={6}
                className="form-control"
                placeholder="123456"
                value={otpCode}
                onChange={(e) => setOtpCode(e.target.value)}
                required
              />
            </div>
            <button type="submit" className="btn btn-primary" disabled={submitting}>
              {submitting ? 'Verifying...' : 'Verify & Sign In'}
            </button>
            <button
              type="button"
              className="btn btn-secondary btn-sm"
              onClick={() => { setRequires2FA(false); setOtpCode(''); setError(''); }}
            >
              Back to Sign In
            </button>
          </form>
        ) : (
          <>
            <form onSubmit={handleSubmit} className="form-grid" style={{ marginTop: '1.25rem' }}>
              <div className="form-group">
                <label htmlFor="login-username">Username</label>
                <input
                  id="login-username"
                  type="text"
                  className="form-control"
                  placeholder="Enter your username"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  autoComplete="username"
                  required
                />
              </div>
              <div className="form-group">
                <label htmlFor="login-password">Password</label>
                <input
                  id="login-password"
                  type="password"
                  className="form-control"
                  placeholder="Enter your password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  autoComplete="current-password"
                  required
                />
              </div>
              <button type="submit" className="btn btn-primary" disabled={submitting}>
                {submitting ? 'Signing in...' : 'Sign In'}
              </button>
            </form>

            <div style={{ marginTop: '1rem', textAlign: 'center' }}>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => { setShowReset(!showReset); setResetMsg(''); setError(''); }}
              >
                {showReset ? 'Hide Password Reset' : 'Forgot Password?'}
              </button>
            </div>

            {resetMsg && <div className="alert alert-success" style={{ marginTop: '1rem' }}>{resetMsg}</div>}

            {showReset && (
              <form onSubmit={handleReset} className="form-grid" style={{ marginTop: '1rem', paddingTop: '1rem', borderTop: '1px solid var(--border)' }}>
                <div className="form-group">
                  <label htmlFor="reset-email">Account Email</label>
                  <input
                    id="reset-email"
                    type="email"
                    className="form-control"
                    placeholder="Enter your department email"
                    value={resetEmail}
                    onChange={(e) => setResetEmail(e.target.value)}
                    required
                  />
                </div>
                <button type="submit" className="btn btn-warning btn-sm">Request Password Reset</button>
              </form>
            )}
          </>
        )}
      </div>
    </div>
  );
}
