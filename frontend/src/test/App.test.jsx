import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import ReportCrimePage from '../pages/ReportCrimePage';
import TrackReportPage from '../pages/TrackReportPage';
import ProtectedRoute from '../components/ProtectedRoute';
import SettingsPage from '../pages/SettingsPage';
import Navbar from '../components/Navbar';
import { AuthProvider } from '../context/AuthContext';
import { PreferencesProvider } from '../context/PreferencesContext';

describe('CRR React Frontend', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('renders ReportCrimePage and validates required fields', () => {
    render(
      <MemoryRouter>
        <ReportCrimePage />
      </MemoryRouter>
    );
    expect(screen.getByText('Report a Crime')).toBeInTheDocument();
    expect(screen.getByLabelText('Region')).toBeInTheDocument();
    expect(screen.getByLabelText('Crime Type')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Submit Report' })).toBeInTheDocument();
  });

  it('redirects unauthenticated users from ProtectedRoute to login', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue({
      ok: true,
      headers: { get: () => 'application/json' },
      json: async () => ({ authenticated: false, user: null }),
    });

    render(
      <AuthProvider>
        <MemoryRouter initialEntries={['/officer/dashboard']}>
          <ProtectedRoute allowedRanks={['Constable']}>
            <div>Secret Dashboard</div>
          </ProtectedRoute>
        </MemoryRouter>
      </AuthProvider>
    );

    await waitFor(() => {
      expect(screen.queryByText('Secret Dashboard')).not.toBeInTheDocument();
    });
  });

  it('allows selecting region and crime type on ReportCrimePage', () => {
    render(
      <MemoryRouter>
        <ReportCrimePage />
      </MemoryRouter>
    );

    const regionSelect = screen.getByLabelText('Region');
    fireEvent.change(regionSelect, { target: { value: 'Yangon' } });
    expect(regionSelect.value).toBe('Yangon');

    const typeSelect = screen.getByLabelText('Crime Type');
    fireEvent.change(typeSelect, { target: { value: 'Theft' } });
    expect(typeSelect.value).toBe('Theft');
  });

  it('renders SettingsPage with system preferences, Myanmar ethnic languages, and 2FA', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue({
      ok: true,
      headers: { get: () => 'application/json' },
      json: async () => ({
        authenticated: true,
        user: { id: 1, username: 'officer1', rank: 'Constable', state: 'Yangon', email: 'o1@example.com' },
      }),
    });

    render(
      <AuthProvider>
        <PreferencesProvider>
          <MemoryRouter>
            <SettingsPage />
          </MemoryRouter>
        </PreferencesProvider>
      </AuthProvider>
    );

    expect(await screen.findByDisplayValue('officer1')).toBeInTheDocument();
    expect(screen.getByLabelText('Appearance')).toBeInTheDocument();
    expect(screen.getByText(/Shan/)).toBeInTheDocument();
    expect(screen.getByText('Profile Details')).toBeInTheDocument();
    expect(screen.getByText('Two-Factor Authentication (2FA)')).toBeInTheDocument();
  });

  it('looks up tracking code on TrackReportPage', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue({
      ok: true,
      headers: { get: () => 'application/json' },
      json: async () => ({
        report: {
          tracking_code: 'CRR-1234ABCD',
          regionname: 'Yangon',
          crimetype: 'Theft',
          status: 'Pending',
          reportdate: '2026-12-05T10:00:00Z',
          casedate: null,
        },
      }),
    });

    render(
      <MemoryRouter>
        <TrackReportPage />
      </MemoryRouter>
    );

    fireEvent.change(screen.getByPlaceholderText(/Enter tracking code/i), {
      target: { value: 'CRR-1234ABCD' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Check Status' }));

    expect(await screen.findByText('CRR-1234ABCD')).toBeInTheDocument();
    expect(screen.getByText('Yangon')).toBeInTheDocument();
  });

  it('hides public and dashboard links from TopNavBar when logged in', async () => {
    vi.spyOn(globalThis, 'fetch').mockImplementation((url) => {
      if (String(url).includes('/api/auth/me/')) {
        return Promise.resolve({
          ok: true,
          headers: { get: () => 'application/json' },
          json: async () => ({
            authenticated: true,
            user: { id: 1, username: 'constable_user', rank: 'Constable', duty_status: 'On Duty' },
          }),
        });
      }
      return Promise.resolve({
        ok: true,
        headers: { get: () => 'application/json' },
        json: async () => ({ unread_count: 0, notifications: [] }),
      });
    });

    render(
      <AuthProvider>
        <MemoryRouter>
          <Navbar />
        </MemoryRouter>
      </AuthProvider>
    );

    expect(await screen.findByRole('button', { name: 'Notifications' })).toBeInTheDocument();
    expect(screen.queryByText('Dashboard')).not.toBeInTheDocument();
    expect(screen.queryByText('Track Report')).not.toBeInTheDocument();
    expect(screen.queryByText('Home')).not.toBeInTheDocument();
    expect(screen.queryByText('Report Crime')).not.toBeInTheDocument();
    expect(screen.queryByText('About')).not.toBeInTheDocument();
    expect(screen.queryByText('Contact')).not.toBeInTheDocument();
  });

  it('applies appearance, date format, and language changes live in SettingsPage', async () => {
    window.localStorage.clear();
    vi.spyOn(globalThis, 'fetch').mockResolvedValue({
      ok: true,
      headers: { get: () => 'application/json' },
      json: async () => ({
        authenticated: true,
        user: { id: 1, username: 'officer1', rank: 'Constable', state: 'Yangon', email: 'o1@example.com' },
      }),
    });

    render(
      <AuthProvider>
        <PreferencesProvider>
          <MemoryRouter>
            <SettingsPage />
          </MemoryRouter>
        </PreferencesProvider>
      </AuthProvider>
    );

    expect(await screen.findByDisplayValue('officer1')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Appearance'), { target: { value: 'dark' } });
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');

    fireEvent.change(screen.getByLabelText('Date Format'), { target: { value: 'YYYY-MM-DD' } });
    expect(screen.getByText(/\d{4}-\d{2}-\d{2}/)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText(/Language/), { target: { value: 'my' } });
    expect(document.documentElement.getAttribute('lang')).toBe('my');
    expect(screen.getByText('စနစ် ဆက်တင်များ')).toBeInTheDocument();
  });

  it('keeps preferences account-specific and resets to English when logged out', async () => {
    window.localStorage.clear();
    window.localStorage.setItem(
      'crr_system_preferences_user_1',
      JSON.stringify({ appearance: 'dark', language: 'my' })
    );

    vi.spyOn(globalThis, 'fetch').mockResolvedValue({
      ok: true,
      headers: { get: () => 'application/json' },
      json: async () => ({ authenticated: false, user: null }),
    });

    render(
      <AuthProvider>
        <PreferencesProvider>
          <MemoryRouter>
            <Navbar />
          </MemoryRouter>
        </PreferencesProvider>
      </AuthProvider>
    );

    await waitFor(() => {
      expect(document.documentElement.getAttribute('lang')).toBe('en');
      expect(document.documentElement.getAttribute('data-theme')).toBe('light');
    });
  });
});
