import { useEffect } from 'react';
import { BrowserRouter, Navigate, Route, Routes, useLocation } from 'react-router-dom';
import { AuthProvider, useAuth } from './context/AuthContext';
import { PreferencesProvider } from './context/PreferencesContext';
import { ToastProvider } from './context/ToastContext';
import Navbar from './components/Navbar';
import DashboardLayout from './components/DashboardLayout';
import ProtectedRoute from './components/ProtectedRoute';
import HomePage from './pages/HomePage';
import AboutPage from './pages/AboutPage';
import ContactPage from './pages/ContactPage';
import LoginPage from './pages/LoginPage';
import ResetPasswordPage from './pages/ResetPasswordPage';
import ReportCrimePage from './pages/ReportCrimePage';
import TrackReportPage from './pages/TrackReportPage';
import ProfilePage from './pages/ProfilePage';
import SettingsPage from './pages/SettingsPage';
import OfficerDashboardPage from './pages/OfficerDashboardPage';
import OfficerRegionalReportsPage from './pages/OfficerRegionalReportsPage';
import OfficerAssignedCasesPage from './pages/OfficerAssignedCasesPage';
import OfficerManageCasesPage from './pages/OfficerManageCasesPage';
import SupervisorDashboardPage from './pages/SupervisorDashboardPage';
import SupervisorRegionalReportsPage from './pages/SupervisorRegionalReportsPage';
import SupervisorRequestsPage from './pages/SupervisorRequestsPage';
import AdminDashboardPage from './pages/AdminDashboardPage';
import AdminReportsPage from './pages/AdminReportsPage';
import AdminUsersPage from './pages/AdminUsersPage';
import AdminRequestsPage from './pages/AdminRequestsPage';
import AdminFeedbackPage from './pages/AdminFeedbackPage';
import AdminAuditLogsPage from './pages/AdminAuditLogsPage';
import { HIGHER_RANKS, LOWER_RANKS } from './constants/regions';

const ADMIN_RANKS = ['Admin', ...HIGHER_RANKS];

function ScrollToTop() {
  const { pathname } = useLocation();
  useEffect(() => {
    window.scrollTo(0, 0);
  }, [pathname]);
  return null;
}

function RoleRoute({ allowedRanks, children }) {
  return (
    <ProtectedRoute allowedRanks={allowedRanks}>
      <DashboardLayout>{children}</DashboardLayout>
    </ProtectedRoute>
  );
}

function TrackReportRoute() {
  const { user } = useAuth();
  if (user) {
    return (
      <DashboardLayout>
        <TrackReportPage />
      </DashboardLayout>
    );
  }
  return <TrackReportPage />;
}

export default function App() {
  return (
    <AuthProvider>
      <PreferencesProvider>
        <ToastProvider>
        <BrowserRouter>
          <ScrollToTop />
          <Navbar />
          <main>
            <Routes>
              <Route path="/" element={<HomePage />} />
              <Route path="/about" element={<AboutPage />} />
              <Route path="/contact" element={<ContactPage />} />
              <Route path="/login" element={<LoginPage />} />
              <Route path="/reset-password/:uid/:token" element={<ResetPasswordPage />} />
              <Route path="/report-crime" element={<ReportCrimePage />} />
              <Route path="/track-report" element={<TrackReportRoute />} />

            <Route
              path="/profile"
              element={
                <RoleRoute>
                  <ProfilePage />
                </RoleRoute>
              }
            />
            <Route
              path="/settings"
              element={
                <RoleRoute>
                  <SettingsPage />
                </RoleRoute>
              }
            />

            <Route
              path="/officer/dashboard"
              element={
                <RoleRoute allowedRanks={LOWER_RANKS}>
                  <OfficerDashboardPage />
                </RoleRoute>
              }
            />
            <Route
              path="/officer/regional-reports"
              element={
                <RoleRoute allowedRanks={LOWER_RANKS}>
                  <OfficerRegionalReportsPage />
                </RoleRoute>
              }
            />
            <Route
              path="/officer/assigned-cases"
              element={
                <RoleRoute allowedRanks={LOWER_RANKS}>
                  <OfficerAssignedCasesPage />
                </RoleRoute>
              }
            />
            <Route
              path="/officer/manage-cases"
              element={
                <RoleRoute allowedRanks={LOWER_RANKS}>
                  <OfficerManageCasesPage />
                </RoleRoute>
              }
            />

            <Route
              path="/supervisor/dashboard"
              element={
                <RoleRoute allowedRanks={HIGHER_RANKS}>
                  <SupervisorDashboardPage />
                </RoleRoute>
              }
            />
            <Route
              path="/supervisor/regional-reports"
              element={
                <RoleRoute allowedRanks={ADMIN_RANKS}>
                  <SupervisorRegionalReportsPage />
                </RoleRoute>
              }
            />
            <Route
              path="/supervisor/requests"
              element={
                <RoleRoute allowedRanks={ADMIN_RANKS}>
                  <SupervisorRequestsPage />
                </RoleRoute>
              }
            />

            <Route
              path="/portal-admin/dashboard"
              element={
                <RoleRoute allowedRanks={ADMIN_RANKS}>
                  <AdminDashboardPage />
                </RoleRoute>
              }
            />
            <Route
              path="/portal-admin/reports"
              element={
                <RoleRoute allowedRanks={ADMIN_RANKS}>
                  <AdminReportsPage />
                </RoleRoute>
              }
            />
            <Route
              path="/portal-admin/users"
              element={
                <RoleRoute allowedRanks={ADMIN_RANKS}>
                  <AdminUsersPage />
                </RoleRoute>
              }
            />
            <Route
              path="/portal-admin/requests"
              element={
                <RoleRoute allowedRanks={ADMIN_RANKS}>
                  <AdminRequestsPage />
                </RoleRoute>
              }
            />
            <Route
              path="/portal-admin/feedback"
              element={
                <RoleRoute allowedRanks={ADMIN_RANKS}>
                  <AdminFeedbackPage />
                </RoleRoute>
              }
            />
            <Route
              path="/portal-admin/audit-logs"
              element={
                <RoleRoute allowedRanks={ADMIN_RANKS}>
                  <AdminAuditLogsPage />
                </RoleRoute>
              }
            />

              <Route path="*" element={<Navigate to="/" replace />} />
            </Routes>
          </main>
        </BrowserRouter>
        </ToastProvider>
      </PreferencesProvider>
    </AuthProvider>
  );
}
