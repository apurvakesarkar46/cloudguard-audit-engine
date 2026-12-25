# 2-Minute Project Demo Script

1. **Authentication (0:00–0:25):** Open `http://localhost:5173`. Show the split-panel Sign In / Create Account screen. Click *Create Account* to highlight live email validation and the password strength checklist, then sign in using the local demo account.
2. **Empty State & Honesty (0:25–0:35):** Point out that the Overview dashboard shows real zeros — no fake hardcoded telemetry — and clearly labels Snapshot Mode as active.
3. **Run Baseline Audit (0:35–0:55):** Open *Run Audit*, show the drag-and-drop JSON/YAML uploader (mention 5 MB limit and safe YAML loading), then click **Run Fixture** on *AWS Sample Snapshot (Misconfigured)*.
4. **Inspect Results & Evidence (0:55–1:25):** Filter by `CRITICAL`, click `STOR-003` to open the evidence & remediation modal, then open the **Not Evaluated & Notes** tab to show that missing fields on `demo-partial-metadata-bucket` were *not* silently marked secure.
5. **Export Report (1:25–1:35):** Click **HTML Report** (and mention JSON & formula-safe CSV exports) to show the escaped executive report.
6. **Compare Scans (1:35–1:55):** Run *AWS Hardened v2 Snapshot (YAML)*, go to **Compare Scans**, and show the deterministic fingerprint diff (**Resolved**, **New**, **Unchanged** findings).
7. **Read-Only Provider Architecture (1:55–2:00):** Finish on **Settings & Status** showing Snapshot Mode active and AWS/Azure/GCP live connectors truthfully marked as not configured and strictly read-only.
