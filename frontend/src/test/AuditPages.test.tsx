import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { AuditResultsPage } from '../pages/AuditResultsPage';
import { RunAuditPage } from '../pages/RunAuditPage';

const MOCK_AUDIT = {
  id: 'audit-12345678',
  name: 'Test AWS Audit',
  provider: 'aws',
  account_id: 'demo-001',
  source_type: 'demo_fixture',
  source_filename: 'aws_sample.json',
  status: 'completed',
  started_at: '2026-12-25T00:00:00Z',
  completed_at: '2026-12-25T00:00:01Z',
  resources_received: 2,
  resources_evaluated: 2,
  rules_evaluated: 5,
  findings_count: 2,
  no_finding_count: 2,
  not_evaluated_count: 1,
  error_count: 0,
  severity_counts: { CRITICAL: 1, HIGH: 1, MEDIUM: 0, LOW: 0, INFO: 0 },
  warnings: [],
  errors: [],
  disclaimer: 'Advisory only.',
  findings: [
    {
      finding_id: 'f-1',
      fingerprint: 'fp-1',
      rule_id: 'STOR-003',
      title: 'Anonymous write access is enabled on storage',
      severity: 'CRITICAL',
      status: 'open',
      provider: 'aws',
      resource_id: 'bucket-1',
      resource_name: 'bucket-public',
      resource_type: 'storage_bucket',
      region: 'ap-south-1',
      category: 'Storage',
      description: 'Anonymous write enabled.',
      rationale: 'Critical risk.',
      evidence: [{ field: 'configuration.anonymous_write', observed: true }],
      impact: 'Data tampering.',
      remediation: ['Disable anonymous write immediately.'],
      confidence: 'high',
    },
    {
      finding_id: 'f-2',
      fingerprint: 'fp-2',
      rule_id: 'NET-001',
      title: 'Management port is open to the public internet',
      severity: 'HIGH',
      status: 'open',
      provider: 'aws',
      resource_id: 'sg-1',
      resource_name: 'legacy-sg',
      resource_type: 'network_rule',
      region: 'ap-south-1',
      category: 'Network',
      description: 'SSH open to internet.',
      rationale: 'High risk.',
      evidence: [{ field: 'configuration.ingress_rules', observed: [{ port: 22 }] }],
      impact: 'Brute force risk.',
      remediation: ['Restrict port 22 to VPN CIDR.'],
      confidence: 'high',
    },
  ],
  evaluation_notes: [
    {
      rule_id: 'STOR-004',
      resource_id: 'bucket-1',
      resource_name: 'bucket-public',
      outcome: 'not_evaluated',
      reason: 'Missing encryption field.',
    },
  ],
};

describe('AuditResultsPage & RunAuditPage', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    globalThis.fetch = vi.fn((input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/api/fixtures')) {
        return Promise.resolve(
          new Response(JSON.stringify([]), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          })
        );
      }
      return Promise.resolve(
        new Response(JSON.stringify(MOCK_AUDIT), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        })
      );
    }) as typeof fetch;
  });

  it('filters findings and opens detail modal', async () => {
    render(<AuditResultsPage auditId="audit-12345678" onNavigate={vi.fn()} />);
    expect(await screen.findByText('Test AWS Audit')).toBeInTheDocument();
    expect(screen.getByText('STOR-003')).toBeInTheDocument();
    expect(screen.getByText('NET-001')).toBeInTheDocument();

    await userEvent.selectOptions(screen.getByLabelText(/filter by severity/i), 'CRITICAL');
    expect(screen.getByText('STOR-003')).toBeInTheDocument();
    expect(screen.queryByText('NET-001')).not.toBeInTheDocument();

    await userEvent.click(screen.getByText('STOR-003'));
    expect(await screen.findByRole('dialog')).toBeInTheDocument();
    expect(screen.getByText('Disable anonymous write immediately.')).toBeInTheDocument();
  });

  it('rejects unsupported file extension during upload validation', async () => {
    render(<RunAuditPage onAuditCompleted={vi.fn()} />);
    const input = document.querySelector('#snapshot-file-input') as HTMLInputElement;
    const badFile = new File(['hello'], 'malware.exe', { type: 'application/octet-stream' });
    await userEvent.upload(input, badFile, { applyAccept: false });
    await waitFor(() => {
      expect(screen.getByText(/unsupported file extension/i)).toBeInTheDocument();
    });
  });
});
