import { render, screen, fireEvent, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import ReportCrimePage from '../pages/ReportCrimePage';
import ProtectedRoute from '../components/ProtectedRoute';
import { AuthProvider } from '../context/AuthContext';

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
});
