"use client";

import { useEffect, useMemo, useState } from "react";
import { useT } from "@/lib/i18n";
import { ClipboardCheck, ShieldCheck, ShieldX, MinusCircle } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { useComplianceFrameworks, useCompliancePosture } from "@/hooks/use-compliance";
import type { ComplianceControlStatus } from "@/lib/api";

const STATUS_STYLE: Record<ComplianceControlStatus["status"], string> = {
  passed: "border-success/30 bg-success-subtle text-success",
  failed: "border-danger/30 bg-danger-subtle text-danger",
  not_assessed: "border-border-strong bg-muted text-muted-foreground",
};

const STATUS_KEY: Record<ComplianceControlStatus["status"], "ui.pass" | "ui.fail" | "ui.notAssessed"> = {
  passed: "ui.pass",
  failed: "ui.fail",
  not_assessed: "ui.notAssessed",
};

// The Russian catalogues get Russian verdicts on the observed control;
// PCI / CIS / ISO keep the shared Pass / Fail / No source data labels.
const RU_FRAMEWORK_IDS = new Set([
  "fstec-117",
  "fstec-21",
  "fstec-239",
  "fz-187",
  "gost-r-57580.1-2017",
]);

const RU_STATUS_KEY: Record<
  ComplianceControlStatus["status"],
  "ui.ruStatus.pass" | "ui.ruStatus.fail" | "ui.ruStatus.notAssessed"
> = {
  passed: "ui.ruStatus.pass",
  failed: "ui.ruStatus.fail",
  not_assessed: "ui.ruStatus.notAssessed",
};

function StatusIcon({ status }: { status: ComplianceControlStatus["status"] }) {
  if (status === "passed") return <ShieldCheck className="h-4 w-4 text-success" />;
  if (status === "failed") return <ShieldX className="h-4 w-4 text-danger" />;
  return <MinusCircle className="h-4 w-4 text-muted-foreground" />;
}

function signalLabel(t: ReturnType<typeof useT>, signal: string, ru: boolean): string {
  const key = `ui.signal.${signal}` as "ui.signal.unpatched_cve";
  if (!ru) return signal.replaceAll("_", " ");
  const label = t(key);
  return label === key ? signal.replaceAll("_", " ") : label;
}

function ControlRow({
  control,
  ru,
}: {
  control: ComplianceControlStatus;
  ru: boolean;
}) {
  const t = useT();
  const [open, setOpen] = useState(false);
  const ref = control.citation || control.control_id;
  const catalogueLabel = control.citation && control.citation !== control.control_id;
  return (
    <li className="border-b border-border/60 last:border-0">
      <button
        type="button"
        onClick={() => setOpen((prev) => !prev)}
        className="flex w-full items-start gap-3 px-4 py-3 text-left hover:bg-muted/40"
      >
        <StatusIcon status={control.status} />
        <span className="min-w-0 flex-1">
          <span className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-xs font-bold text-foreground">{ref}</span>
            {catalogueLabel ? (
              <span className="font-mono text-xs text-muted-foreground">
                {t("ui.catalogueId")}: {control.control_id}
              </span>
            ) : null}
            <span className="text-sm text-foreground">{control.title}</span>
          </span>
          <span className="mt-1 block text-xs text-muted-foreground">{control.rationale}</span>
          {control.status === "failed" && control.recommendation ? (
            <span className="mt-1 block whitespace-pre-line text-xs text-foreground">
              <span className="font-semibold">{t("ui.recommendation")}: </span>
              {control.recommendation}
            </span>
          ) : null}
        </span>
        <span className="flex shrink-0 items-center gap-2">
          {control.failing_count > 0 ? (
            <Badge variant="outline" className="border-danger/30 text-danger">
              {ru
                ? `${t("ui.ruFailing")}: ${control.failing_count}`
                : `${control.failing_count} failing`}
            </Badge>
          ) : null}
          {control.accepted_count > 0 ? (
            <Badge variant="outline" className="border-warning/30 text-warning">
              {ru
                ? `${t("ui.ruAccepted")}: ${control.accepted_count}`
                : `${control.accepted_count} accepted`}
            </Badge>
          ) : null}
          <Badge variant="outline" className={STATUS_STYLE[control.status]}>
            {t(ru ? RU_STATUS_KEY[control.status] : STATUS_KEY[control.status])}
          </Badge>
        </span>
      </button>
      {open ? (
        <div className="border-t border-border/60 bg-muted/20 px-4 py-3 text-xs">
          {control.status === "not_assessed" ? (
            <p className="text-muted-foreground">
              {ru
                ? t("prose.notAssessedBecauseRu")
                : t("prose.notAssessedBecause", {
                    reason: control.not_assessed_reason ?? t("ui.notAssessed"),
                  })}
            </p>
          ) : control.evidence.length === 0 ? (
            <p className="text-muted-foreground">
              {t(ru ? "prose.noFailingEvidenceRu" : "prose.noFailingEvidence", {
                floor: control.severity_floor,
              })}
            </p>
          ) : (
            <ul className="space-y-1">
              {control.evidence.map((item) => (
                <li key={`${item.kind}-${item.ref_id}`} className="flex flex-wrap gap-2">
                  <span className="font-mono text-foreground">{item.label}</span>
                  <span className="text-muted-foreground">{item.detail}</span>
                  <span className="text-muted-foreground">
                    ({ru ? `${t("prose.evidenceSignals")}: ` : ""}
                    {item.signals.map((signal) => signalLabel(t, signal, ru)).join(", ")})
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
      ) : null}
    </li>
  );
}

export default function CompliancePage() {
  const t = useT();
  const frameworksQuery = useComplianceFrameworks();
  const frameworks = useMemo(() => frameworksQuery.data ?? [], [frameworksQuery.data]);
  const [frameworkId, setFrameworkId] = useState<string | null>(null);

  useEffect(() => {
    if (!frameworkId && frameworks.length > 0) setFrameworkId(frameworks[0].framework_id);
  }, [frameworks, frameworkId]);

  const postureQuery = useCompliancePosture(frameworkId);
  const posture = postureQuery.data;
  const ru = RU_FRAMEWORK_IDS.has(posture?.framework_id ?? "");

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-bold text-foreground">
            <ClipboardCheck className="h-5 w-5 text-primary" />
            {t("prose.compliancePosture")}
          </h1>
          <p className="text-sm text-muted-foreground">
            {t("prose.controlsAssessedFromThisTenants")}
          </p>
        </div>
        <Select value={frameworkId ?? ""} onValueChange={setFrameworkId}>
          <SelectTrigger className="w-72">
            <SelectValue placeholder={t("select.framework")} />
          </SelectTrigger>
          <SelectContent>
            {frameworks.map((framework) => (
              <SelectItem key={framework.framework_id} value={framework.framework_id}>
                {framework.name} {framework.version}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </div>

      {postureQuery.isLoading ? (
        <p className="text-sm text-muted-foreground">Loading…</p>
      ) : postureQuery.error ? (
        <p className="text-sm text-danger">{(postureQuery.error as Error).message}</p>
      ) : posture ? (
        <>
          <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-xl border border-border bg-card p-4">
              <p className="text-xs uppercase tracking-wide text-muted-foreground">
                {ru ? t("ui.ruScoreCaption") : t("prose.assessedControlsPassing")}
              </p>
              <p className="mt-1 text-2xl font-bold text-foreground">
                {posture.controls_passed}/{posture.controls_assessed}
                {posture.coverage_score !== null ? (
                  <span className="ml-2 text-base text-muted-foreground">
                    {posture.coverage_score}%
                  </span>
                ) : null}
              </p>
            </div>
            <div className="rounded-xl border border-border bg-card p-4">
              <p className="text-xs uppercase tracking-wide text-muted-foreground">
                {ru ? t("ui.ruFailingCaption") : t("ui.failing")}
              </p>
              <p className="mt-1 text-2xl font-bold text-danger">{posture.controls_failed}</p>
            </div>
            <div className="rounded-xl border border-border bg-card p-4">
              <p className="text-xs uppercase tracking-wide text-muted-foreground">
                {ru ? t("ui.ruNotAssessedCaption") : t("ui.notAssessed")}
              </p>
              <p className="mt-1 text-2xl font-bold text-muted-foreground">
                {posture.controls_not_assessed}
              </p>
            </div>
            <div className="rounded-xl border border-border bg-card p-4">
              <p className="text-xs uppercase tracking-wide text-muted-foreground">{t("ui.evidenceBase")}</p>
              <p className="mt-1 text-sm text-foreground">
                {ru
                  ? t("ui.ruEvidenceBase", {
                      findings: posture.open_findings,
                      assets: posture.asset_count,
                    })
                  : `${posture.open_findings} open findings · ${posture.asset_count} assets`}
              </p>
              {/* A control can pass because the estate was fixed or because the
                  findings behind it were marked as never real, and the score is
                  the same number either way. It is not docked for that — a
                  verdict is a correction to the evidence, and penalising it
                  would put the incentive back on leaving noise open — but the
                  reader of a compliance page is exactly the reader who has to
                  be able to tell the two apart. */}
              {posture.suppressed_findings > 0 ? (
                <p className="mt-1 text-xs text-warning">
                  {ru
                    ? t("ui.ruSuppressed", { count: posture.suppressed_findings })
                    : `${posture.suppressed_findings} finding${
                        posture.suppressed_findings === 1 ? "" : "s"
                      } held out by a false-positive verdict`}
                </p>
              ) : null}
            </div>
          </div>

          {/* The scope note is not decoration: without it a coverage score is
              read as a compliance percentage for the whole standard. */}
          <p className="rounded-lg border border-warning/20 bg-warning-subtle px-4 py-3 text-xs text-muted-foreground">
            <span className="font-semibold text-warning">{ru ? t("ui.ruScope") : "Scope:"} </span>
            {posture.scope_note}{" "}
            {ru
              ? `Показатель — доля оценённых пунктов, которые прошли, а не утверждение о соответствии ${posture.name} ${posture.version}.`
              : `The score is the share of assessed controls that pass, not a statement of compliance with ${posture.name} ${posture.version}.`}
          </p>

          <div className="rounded-xl border border-border bg-card">
            <ul>
              {posture.controls.map((control) => (
                <ControlRow key={control.control_id} control={control} ru={ru} />
              ))}
            </ul>
          </div>
        </>
      ) : null}
    </div>
  );
}
