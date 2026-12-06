import { createContext, useContext, useEffect, useState, useCallback } from 'react';
import { apiRequest } from '../api/client';
import { HIGHER_RANKS, LOWER_RANKS } from '../constants/regions';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [loading, setLoading] = useState(true);

  const refreshUser = useCallback(async () => {
    try {
      const data = await apiRequest('/api/auth/me/');
      setUser(data.authenticated ? data.user : null);
    } catch {
      setUser(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshUser();
  }, [refreshUser]);

  const login = async (username, password) => {
    const data = await apiRequest('/api/auth/login/', {
      method: 'POST',
      body: { username, password },
    });
    if (data.requires_2fa) {
      return { requires_2fa: true };
    }
    setUser(data.user);
    return data.user;
  };

  const verify2FA = async (otpCode) => {
    const data = await apiRequest('/api/auth/login/verify-2fa/', {
      method: 'POST',
      body: { otp_code: otpCode },
    });
    setUser(data.user);
    return data.user;
  };

  const logout = async () => {
    await apiRequest('/api/auth/logout/', { method: 'POST' });
    setUser(null);
  };

  const role = user?.rank || null;
  const isLowerOfficer = Boolean(user && LOWER_RANKS.includes(role));
  const isHigherOfficer = Boolean(user && HIGHER_RANKS.includes(role));
  const isAdmin = Boolean(user && (role === 'Admin' || user.is_superuser));

  return (
    <AuthContext.Provider
      value={{
        user,
        loading,
        login,
        verify2FA,
        logout,
        refreshUser,
        isLowerOfficer,
        isHigherOfficer,
        isAdmin,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside AuthProvider');
  }
  return ctx;
}
