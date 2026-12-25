import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App';

describe('CloudGuard Audit Frontend', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    localStorage.clear();
    globalThis.fetch = vi.fn((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/api/auth/me')) {
        return Promise.resolve(
          new Response(JSON.stringify({ detail: 'Authentication required.' }), {
            status: 401,
            headers: { 'content-type': 'application/json' },
          })
        );
      }
      if (url.includes('/api/auth/demo-status')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              demo_mode: true,
              demo_email: 'analyst@cloudguard.dev',
              demo_password_hint: 'CloudGuard!2026',
              notice: 'Local evaluation mode.',
            }),
            { status: 200, headers: { 'content-type': 'application/json' } }
          )
        );
      }
      return Promise.resolve(
        new Response(JSON.stringify({}), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        })
      );
    }) as typeof fetch;
  });

  it('renders login page and validates empty / malformed inputs', async () => {
    render(<App />);
    const submitBtn = await screen.findByRole('button', { name: /sign in/i });
    await userEvent.click(submitBtn);

    expect(await screen.findByText('Email address is required.')).toBeInTheDocument();
    expect(screen.getByText('Password is required.')).toBeInTheDocument();

    await userEvent.type(screen.getByLabelText(/work email/i), 'not-an-email');
    await userEvent.click(submitBtn);
    expect(await screen.findByText(/enter a valid email address/i)).toBeInTheDocument();
  });

  it('switches to create account mode and shows password strength checklist', async () => {
    render(<App />);
    const tab = await screen.findByRole('tab', { name: /create account/i });
    await userEvent.click(tab);

    const pwInput = screen.getByLabelText(/^password$/i);
    await userEvent.type(pwInput, 'Strong!2026');
    await waitFor(() => {
      expect(screen.getByText(/^Strong$/)).toBeInTheDocument();
    });
    expect(screen.getByText('8+ characters')).toBeInTheDocument();
  });

  it('fills demo credentials when clicking Use Demo Credentials', async () => {
    render(<App />);
    const demoBtn = await screen.findByRole('button', { name: /use demo credentials/i });
    await userEvent.click(demoBtn);

    expect(screen.getByLabelText(/work email/i)).toHaveValue('analyst@cloudguard.dev');
    expect(screen.getByLabelText(/^password$/i)).toHaveValue('CloudGuard!2026');
  });
});
