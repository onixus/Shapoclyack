import { runText } from "@/lib/run-presentation";
import { useT } from "@/lib/i18n";

export function RunDiffPanel({
  counts,
  coverageReason = null,
}: {
  counts: Record<string, number>;
  coverageReason?: string | null;
}) {
  const t = useT();
  return (
    <div className="rounded-xl border border-border bg-card p-4 font-mono text-xs">
      <p className="font-bold uppercase tracking-wider text-foreground">
        {t("ui.executionDeltaDiffVsPreviousRun")}
      </p>
      <div className="mt-2 flex flex-wrap gap-4 text-foreground">
        <div>
          <span className="text-muted-foreground">{runText(t.locale, "Hosts")}: </span>
          <span className="text-success font-bold">
            +{counts.hosts_added || 0}
          </span>{" "}
          /{" "}
          <span className="text-danger font-bold">
            -{counts.hosts_removed || 0}
          </span>
        </div>
        <div>
          <span className="text-muted-foreground">{runText(t.locale, "Ports")}: </span>
          <span className="text-success font-bold">
            +{counts.ports_added || 0}
          </span>{" "}
          /{" "}
          <span className="text-danger font-bold">
            -{counts.ports_removed || 0}
          </span>
        </div>
        <div>
          <span className="text-muted-foreground">{runText(t.locale, "Vulnerabilities")}: </span>
          <span className="text-success font-bold">
            +{counts.vulns_added || 0}
          </span>{" "}
          /{" "}
          <span className="text-danger font-bold">
            -{counts.vulns_removed || 0}
          </span>
        </div>
      </div>
      <p className="mt-2 text-muted-foreground">
        {t("ui.diffRemovedNotConfirmedFixed")}
        {counts.stages_settled === 0
          ? ` ${t("ui.diffCoverageNotComparable")}${coverageReason ? ` (${coverageReason})` : ""}`
          : ""}
      </p>
    </div>
  );
}
