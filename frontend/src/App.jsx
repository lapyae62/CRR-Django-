import { BrowserRouter, Navigate, Route, Routes } from 'react-router-dom';
import { AuthProvider } from './context/AuthContext';
import Navbar from './components/Navbar';
import ProtectedRoute from './components/ProtectedRoute';
import HomePage from './pages/HomePage';
import AboutPage from './pages/AboutPage';
import ContactPage from './pages/ContactPage';
import LoginPage from './pages/LoginPage';
import ReportCrimePage from './pages/ReportCrimePage';
import ProfilePage from './pages/ProfilePage';
import OfficerDashboardPage from './pages/OfficerDashboardPage';
import OfficerRegionalReportsPage from './pages/OfficerRegionalReportsPage';
import OfficerAssignedCasesPage from './pages/OfficerAssignedCasesPage';
import OfficerManageCasesPage from './pages/OfficerManageCasesPage';
import SupervisorDashboardPage from './pages/SupervisorDashboardPage';
import SupervisorRegionalReportsPage from './pages/SupervisorRegionalReportsPage';
import SupervisorRequestsPage from './pages/SupervisorRequestsPage';
import AdminReportsPage from './pages/AdminReportsPage';
import AdminUsersPage from './pages/AdminUsersPage';
import AdminRequestsPage from './pages/AdminRequestsPage';
import AdminFeedbackPage from './pages/AdminFeedbackPage';
import AdminAuditLogsPage from './pages/AdminAuditLogsPage';
import { HIGHER_RANKS, LOWER_RANKS } from './constants/regions';

const ADMIN_RANKS = ['Admin', ...HIGHER_RANKS];

export default function App() {
  return (
    <AuthProvider>
      <BrowserRouter>
        <Navbar />
        <main>
          <Routes>
            <Route path="/" element={<HomePage />} />
            <Route path="/about" element={<AboutPage />} />
            <Route path="/contact" element={<ContactPage />} />
            <Route path="/login" element={<LoginPage />} />
            <Route path="/report-crime" element={<ReportCrimePage />} />

            <Route
              path="/profile"
              element={
                <ProtectedRoute>
                  <ProfilePage />
                </ProtectedRoute>
              }
            />

            <Route
              path="/officer/dashboard"
              element={
                <ProtectedRoute allowedRanks={LOWER_RANKS}>
                  <OfficerDashboardPage />
                </ProtectedRoute>
              }
            />
            <Route
              path="/officer/regional-reports"
              element={
                <ProtectedRoute allowedRanks={LOWER_RANKS}>
                  <OfficerRegionalReportsPage />
                </ProtectedRoute>
              }
            />
            <Route
              path="/officer/assigned-cases"
              element={
                <ProtectedRoute allowedRanks={LOWER_RANKS}>
                  <OfficerAssignedCasesPage />
                </ProtectedRoute>
              }
            />
            <Route
              path="/officer/manage-cases"
              element={
                <ProtectedRoute allowedRanks={LOWER_RANKS}>
                  <OfficerManageCasesPage />
                </ProtectedRoute>
              }
            />

            <Route
              path="/supervisor/dashboard"
              element={
                <ProtectedRoute allowedRanks={HIGHER_RANKS}>
                  <SupervisorDashboardPage />
                </ProtectedRoute>
              }
            />
            <Route
              path="/supervisor/regional-reports"
              element={
                <ProtectedRoute allowedRanks={ADMIN_RANKS}>
                  <SupervisorRegionalReportsPage />
                </ProtectedRoute>
              }
            />
            <Route
              path="/supervisor/requests"
              element={
                <ProtectedRoute allowedRanks={ADMIN_RANKS}>
                  <SupervisorRequestsPage />
                </ProtectedRoute>
              }
            />

            <Route
              path="/portal-admin/reports"
              element={
                <ProtectedRoute allowedRanks={ADMIN_RANKS}>
                  <AdminReportsPage />
                </ProtectedRoute>
              }
            />
            <Route
              path="/portal-admin/users"
              element={
                <ProtectedRoute allowedRanks={ADMIN_RANKS}>
                  <AdminUsersPage />
                </ProtectedRoute>
              }
            />
            <Route
              path="/portal-admin/requests"
              element={
                <ProtectedRoute allowedRanks={ADMIN_RANKS}>
                  <AdminRequestsPage />
                </ProtectedRoute>
              }
            />
            <Route
              path="/portal-admin/feedback"
              element={
                <ProtectedRoute allowedRanks={ADMIN_RANKS}>
                  <AdminFeedbackPage />
                </ProtectedRoute>
              }
            />
            <Route
              path="/portal-admin/audit-logs"
              element={
                <ProtectedRoute allowedRanks={ADMIN_RANKS}>
                  <AdminAuditLogsPage />
                </ProtectedRoute>
              }
            />

            <Route path="*" element={<Navigate to="/" replace />} />
          </Routes>
        </main>
      </BrowserRouter>
    </AuthProvider>
  );
}
