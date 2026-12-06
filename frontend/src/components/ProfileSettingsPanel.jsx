import { useEffect, useState } from 'react';
import QRCode from 'qrcode';
import { apiRequest } from '../api/client';
import { useAuth } from '../context/AuthContext';
import { usePreferences } from '../context/PreferencesContext';

export default function ProfileSettingsPanel() {
  const { user, refreshUser } = useAuth();
  const { t } = usePreferences();
  const [firstName, setFirstName] = useState(user?.first_name || '');
  const [lastName, setLastName] = useState(user?.last_name || '');
  const [email, setEmail] = useState(user?.email || '');
  const [profileMsg, setProfileMsg] = useState({ type: '', text: '' });
  const [savingProfile, setSavingProfile] = useState(false);

  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [passwordMsg, setPasswordMsg] = useState({ type: '', text: '' });
  const [savingPassword, setSavingPassword] = useState(false);

  const [twofaSetup, setTwofaSetup] = useState(null);
  const [qrDataUrl, setQrDataUrl] = useState('');
  const [otpCode, setOtpCode] = useState('');
  const [disablePw, setDisablePw] = useState('');
  const [twofaMsg, setTwofaMsg] = useState({ type: '', text: '' });

  useEffect(() => {
    setFirstName(user?.first_name || '');
    setLastName(user?.last_name || '');
    setEmail(user?.email || '');
  }, [user]);

  const handleProfileSubmit = async (e) => {
    e.preventDefault();
    setSavingProfile(true);
    setProfileMsg({ type: '', text: '' });
    try {
      const res = await apiRequest('/api/profile/update/', {
        method: 'POST',
        body: { first_name: firstName, last_name: lastName, email },
      });
      await refreshUser();
      setProfileMsg({ type: 'success', text: res.message });
    } catch (err) {
      setProfileMsg({ type: 'error', text: err.message });
    } finally {
      setSavingProfile(false);
    }
  };

  const handlePasswordSubmit = async (e) => {
    e.preventDefault();
    setPasswordMsg({ type: '', text: '' });

    if (newPassword !== confirmPassword) {
      setPasswordMsg({ type: 'error', text: 'New passwords do not match.' });
      return;
    }

    setSavingPassword(true);
    try {
      const res = await apiRequest('/api/profile/password/', {
        method: 'POST',
        body: { current_password: currentPassword, new_password: newPassword },
      });
      setPasswordMsg({ type: 'success', text: res.message });
      setCurrentPassword('');
      setNewPassword('');
      setConfirmPassword('');
    } catch (err) {
      setPasswordMsg({ type: 'error', text: err.message });
    } finally {
      setSavingPassword(false);
    }
  };

  const handleStart2FA = async () => {
    setTwofaMsg({ type: '', text: '' });
    try {
      const data = await apiRequest('/api/profile/2fa/setup/');
      setTwofaSetup(data);
      if (data.otpauth_uri) {
        const url = await QRCode.toDataURL(data.otpauth_uri, { width: 180, margin: 1 });
        setQrDataUrl(url);
      }
    } catch (err) {
      setTwofaMsg({ type: 'error', text: err.message });
    }
  };

  const handleEnable2FA = async (e) => {
    e.preventDefault();
    setTwofaMsg({ type: '', text: '' });
    try {
      const res = await apiRequest('/api/profile/2fa/enable/', {
        method: 'POST',
        body: { otp_code: otpCode },
      });
      await refreshUser();
      setTwofaSetup(null);
      setOtpCode('');
      setTwofaMsg({ type: 'success', text: res.message });
    } catch (err) {
      setTwofaMsg({ type: 'error', text: err.message });
    }
  };

  const handleDisable2FA = async (e) => {
    e.preventDefault();
    setTwofaMsg({ type: '', text: '' });
    try {
      const res = await apiRequest('/api/profile/2fa/disable/', {
        method: 'POST',
        body: { password: disablePw },
      });
      await refreshUser();
      setDisablePw('');
      setTwofaMsg({ type: 'success', text: res.message });
    } catch (err) {
      setTwofaMsg({ type: 'error', text: err.message });
    }
  };

  return (
    <div className="grid-3" style={{ gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))' }}>
      <div className="card">
        <h3>{t('profile_details')}</h3>
        <p className="muted">Update your personal contact information.</p>

        {profileMsg.text && (
          <div className={`alert ${profileMsg.type === 'success' ? 'alert-success' : 'alert-error'}`}>
            {profileMsg.text}
          </div>
        )}

        <form onSubmit={handleProfileSubmit} className="form-grid">
          <div className="form-group">
            <label htmlFor="settings-username">Username</label>
            <input id="settings-username" type="text" className="form-control" value={user?.username || ''} disabled />
          </div>
          <div className="form-group">
            <label htmlFor="settings-first-name">First Name</label>
            <input
              id="settings-first-name"
              type="text"
              className="form-control"
              value={firstName}
              onChange={(e) => setFirstName(e.target.value)}
            />
          </div>
          <div className="form-group">
            <label htmlFor="settings-last-name">Last Name</label>
            <input
              id="settings-last-name"
              type="text"
              className="form-control"
              value={lastName}
              onChange={(e) => setLastName(e.target.value)}
            />
          </div>
          <div className="form-group">
            <label htmlFor="settings-email">Email Address</label>
            <input
              id="settings-email"
              type="email"
              className="form-control"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          </div>
          <button type="submit" className="btn btn-primary" disabled={savingProfile}>
            {savingProfile ? 'Saving...' : 'Save Profile'}
          </button>
        </form>
      </div>

      <div className="card">
        <h3>{t('change_password')}</h3>
        <p className="muted">Use a strong password to keep your account secure.</p>

        {passwordMsg.text && (
          <div className={`alert ${passwordMsg.type === 'success' ? 'alert-success' : 'alert-error'}`}>
            {passwordMsg.text}
          </div>
        )}

        <form onSubmit={handlePasswordSubmit} className="form-grid">
          <div className="form-group">
            <label htmlFor="settings-current-pw">Current Password</label>
            <input
              id="settings-current-pw"
              type="password"
              className="form-control"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              required
            />
          </div>
          <div className="form-group">
            <label htmlFor="settings-new-pw">New Password</label>
            <input
              id="settings-new-pw"
              type="password"
              className="form-control"
              value={newPassword}
              onChange={(e) => setNewPassword(e.target.value)}
              required
            />
          </div>
          <div className="form-group">
            <label htmlFor="settings-confirm-pw">Confirm New Password</label>
            <input
              id="settings-confirm-pw"
              type="password"
              className="form-control"
              value={confirmPassword}
              onChange={(e) => setConfirmPassword(e.target.value)}
              required
            />
          </div>
          <button type="submit" className="btn btn-warning" disabled={savingPassword}>
            {savingPassword ? 'Updating...' : 'Update Password'}
          </button>
        </form>
      </div>

      <div className="card">
        <h3>{t('two_factor_title')}</h3>
        <p className="muted">
          Status:{' '}
          <span className={`badge ${user?.totp_enabled ? 'badge-resolved' : 'badge-pending'}`}>
            {user?.totp_enabled ? 'Enabled' : 'Disabled'}
          </span>
        </p>

        {twofaMsg.text && (
          <div className={`alert ${twofaMsg.type === 'success' ? 'alert-success' : 'alert-error'}`}>
            {twofaMsg.text}
          </div>
        )}

        {user?.totp_enabled ? (
          <form onSubmit={handleDisable2FA} className="form-grid">
            <div className="form-group">
              <label htmlFor="disable-2fa-pw">Confirm Password to Disable</label>
              <input
                id="disable-2fa-pw"
                type="password"
                className="form-control"
                value={disablePw}
                onChange={(e) => setDisablePw(e.target.value)}
                required
              />
            </div>
            <button type="submit" className="btn btn-danger">Disable 2FA</button>
          </form>
        ) : twofaSetup ? (
          <form onSubmit={handleEnable2FA} className="form-grid">
            <div className="alert alert-warning" style={{ wordBreak: 'break-all' }}>
              {qrDataUrl && (
                <div style={{ textAlign: 'center', marginBottom: '0.75rem' }}>
                  <img
                    src={qrDataUrl}
                    alt="Scan this QR code with your authenticator app"
                    style={{ width: 180, height: 180, borderRadius: 8, background: '#fff', padding: 6 }}
                  />
                </div>
              )}
              <div><strong>Manual Key:</strong> <code>{twofaSetup.secret}</code></div>
              <div className="muted" style={{ fontSize: '0.78rem', marginTop: '0.35rem' }}>
                Scan the QR code (or enter the key manually) in Google Authenticator, Microsoft Authenticator, or Authy, then enter the 6-digit code below.
              </div>
            </div>
            <div className="form-group">
              <label htmlFor="enable-2fa-otp">Verification Code</label>
              <input
                id="enable-2fa-otp"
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
            <button type="submit" className="btn btn-success">Confirm &amp; Enable 2FA</button>
          </form>
        ) : (
          <button type="button" className="btn btn-primary" onClick={handleStart2FA}>
            Set Up 2FA
          </button>
        )}
      </div>
    </div>
  );
}
