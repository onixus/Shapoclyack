import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import CompliancePage from "@/app/(dashboard)/compliance/page";
import * as apiModule from "@/lib/api";
import type { CompliancePosture } from "@/lib/api";

function posture(overrides: Partial<CompliancePosture> = {}): CompliancePosture {
  return {
    framework_id: "pci-dss-4.0",
    name: "PCI DSS",
    version: "4.0",
    scope_note: "Covers the requirements this platform can produce evidence for.",
    generated_at: "2026-08-31T10:00:00Z",
    asset_count: 12,
    open_findings: 7,
    suppressed_findings: 0,
    controls_total: 3,
    controls_assessed: 2,
    controls_passed: 1,
    controls_failed: 1,
    controls_not_assessed: 1,
    coverage_score: 50,
    controls: [
      {
        control_id: "6.3.3",
        title: "Security patches are installed within the defined window",
        status: "failed",
        rationale: "A critical finding past its SLA deadline.",
        signals: ["overdue_remediation"],
        combinations: [],
        severity_floor: "high",
        failing_count: 2,
        accepted_count: 1,
        evidence: [
          {
            kind: "finding",
            ref_id: "vln_1",
            label: "CVE-2024-0001",
            severity: "critical",
            detail: "asset a1, port 443",
            signals: ["overdue_remediation"],
            accepted: false,
          },
        ],
        not_assessed_reason: null,
      },
      {
        control_id: "12.5.1",
        title: "An inventory of in-scope system components is maintained",
        status: "not_assessed",
        rationale: "Assets with no classification.",
        signals: ["stale_asset"],
        combinations: [],
        severity_floor: "low",
        failing_count: 0,
        accepted_count: 0,
        evidence: [],
        not_assessed_reason: "no assets data in this tenant",
      },
    ],
    ...overrides,
  };
}

function renderPage() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={queryClient}>
      <CompliancePage />
    </QueryClientProvider>,
  );
}

describe("CompliancePage", () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    vi.spyOn(apiModule, "fetchComplianceFrameworks").mockResolvedValue([
      {
        framework_id: "pci-dss-4.0",
        name: "PCI DSS",
        version: "4.0",
        scope_note: "subset",
        control_count: 10,
        labels: "en",
      },
    ]);
  });

  it("shows the score as assessed controls and refuses to call it compliance", async () => {
    vi.spyOn(apiModule, "fetchCompliancePosture").mockResolvedValue(posture());
    renderPage();

    expect(await screen.findByText("1/2")).toBeInTheDocument();
    expect(screen.getByText("50%")).toBeInTheDocument();
    expect(
      screen.getByText(/not a statement of compliance with PCI DSS 4\.0/i),
    ).toBeInTheDocument();
  });

  it("expands a control to its evidence, and says why one was not assessed", async () => {
    vi.spyOn(apiModule, "fetchCompliancePosture").mockResolvedValue(posture());
    renderPage();

    const failing = await screen.findByText(
      "Security patches are installed within the defined window",
    );
    await userEvent.click(failing);
    await waitFor(() => expect(screen.getByText("CVE-2024-0001")).toBeInTheDocument());

    await userEvent.click(
      screen.getByText("An inventory of in-scope system components is maintained"),
    );
    expect(await screen.findByText(/no assets data in this tenant/i)).toBeInTheDocument();
  });

  it("says how many findings a verdict is holding out of the score", async () => {
    // A control can pass because the estate was fixed or because the findings
    // behind it were marked as never real, and the score is the same number
    // either way. The score is not docked for it — that would put the
    // incentive back on leaving noise open — so the disclosure is the only
    // thing that lets a reader tell the two apart.
    vi.spyOn(apiModule, "fetchCompliancePosture").mockResolvedValue(
      posture({ suppressed_findings: 4 }),
    );
    renderPage();

    expect(
      await screen.findByText(/4 findings held out by a false-positive verdict/i),
    ).toBeInTheDocument();
  });

  it("says nothing about verdicts when there are none", async () => {
    vi.spyOn(apiModule, "fetchCompliancePosture").mockResolvedValue(posture());
    renderPage();

    expect(await screen.findByText("50%")).toBeInTheDocument();
    expect(screen.queryByText(/false-positive verdict/i)).not.toBeInTheDocument();
  });

  it("does not present an unassessable estate as a pass", async () => {
    vi.spyOn(apiModule, "fetchCompliancePosture").mockResolvedValue(
      posture({
        controls_assessed: 0,
        controls_passed: 0,
        controls_failed: 0,
        coverage_score: null,
      }),
    );
    renderPage();

    expect(await screen.findByText("0/0")).toBeInTheDocument();
    expect(screen.queryByText("100%")).not.toBeInTheDocument();
  });

  it("shows Russian statuses and the recommendation for a Russian catalogue", async () => {
    vi.spyOn(apiModule, "fetchComplianceFrameworks").mockResolvedValue([
      {
        framework_id: "fstec-117",
        name: "ФСТЭК № 117 (ГИС)",
        version: "2025",
        scope_note: "Каталог наблюдаемых мер.",
        control_count: 1,
        labels: "ru",
      },
    ]);
    vi.spyOn(apiModule, "fetchCompliancePosture").mockResolvedValue(
      posture({
        framework_id: "fstec-117",
        name: "ФСТЭК № 117 (ГИС)",
        version: "2025",
        scope_note: "Каталог наблюдаемых мер.",
        controls: [
          {
            control_id: "КУ",
            citation: "п. 3.3 № 117",
            title: "Управление уязвимостями (п. 3.3)",
            status: "failed",
            rationale: "Открытые критичные и высокие CVE.",
            signals: ["unpatched_cve"],
            combinations: [],
            severity_floor: "high",
            failing_count: 2,
            accepted_count: 1,
            evidence: [],
            recommendation: "Закройте открытую находку с идентификатором CVE.",
            not_assessed_reason: null,
          },
        ],
      }),
    );
    renderPage();

    expect(await screen.findByText("Не соответствует")).toBeInTheDocument();
    expect(screen.getByText(/Закройте открытую находку с идентификатором CVE\./)).toBeInTheDocument();
    expect(screen.getByText("не соответствует: 2")).toBeInTheDocument();
    expect(screen.getByText("принятый риск: 1")).toBeInTheDocument();
    expect(
      screen.getByText(/не утверждение о соответствии ФСТЭК № 117 \(ГИС\) 2025\./),
    ).toBeInTheDocument();
  });
});
