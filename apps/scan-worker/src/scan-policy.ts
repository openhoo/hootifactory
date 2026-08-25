import {
  type RegistryScanPolicyRow,
  resolveRegistryScanPolicy,
} from "@hootifactory/registry-platform/governance";
import {
  type ArtifactState,
  maxSeverity,
  type NormalizedFinding,
  type PolicyMode,
  SEVERITY_ORDER,
  type Severity,
} from "@hootifactory/scan-core";

type ScanPolicyArtifactState = Exclude<ArtifactState, "pending">;

export interface ScanPolicyRules {
  mode?: PolicyMode | null;
  blockOnSeverity?: Severity | null;
  blockOnMalware?: string | null;
  denyLicenses?: string[] | null;
  maxCvss?: number | null;
}

export interface ScanPolicyEvaluation {
  highest: Severity;
  maxCvss: number;
  mode: PolicyMode;
  threshold: Severity;
  reasons: {
    severityViolates: boolean;
    malwareViolates: boolean;
    cvssViolates: boolean;
    licenseViolates: boolean;
  };
  state: ScanPolicyArtifactState;
}

export function loadPolicy(orgId: string, repoName: string): Promise<RegistryScanPolicyRow | null> {
  return resolveRegistryScanPolicy(orgId, repoName);
}

export function dedupeFindings(items: NormalizedFinding[]): NormalizedFinding[] {
  const byKey = new Map<string, NormalizedFinding>();
  for (const finding of items) {
    const key = `${finding.type}:${finding.vulnId ?? finding.title ?? ""}:${
      finding.purl ?? finding.packageName ?? ""
    }`;
    const kept = byKey.get(key);
    byKey.set(key, kept ? mergeDuplicateFinding(kept, finding) : finding);
  }
  return [...byKey.values()];
}

/**
 * Grype and Trivy can report the same CVE/PURL, and fan-out appends results in
 * completion order — keeping whichever duplicate arrived first would make the
 * policy outcome nondeterministic and could discard a critical behind a high.
 * Merge conservatively instead: the worse severity wins, and the higher CVSS
 * score survives even when it came from the lower-severity copy (dropping a 9.8
 * behind a kept 7.5 would silently loosen a maxCvss gate). Fully equal
 * duplicates keep the first.
 */
function mergeDuplicateFinding(a: NormalizedFinding, b: NormalizedFinding): NormalizedFinding {
  const worst = SEVERITY_ORDER[a.severity] >= SEVERITY_ORDER[b.severity] ? a : b;
  const cvssA = typeof a.cvssScore === "number" ? a.cvssScore : -1;
  const cvssB = typeof b.cvssScore === "number" ? b.cvssScore : -1;
  const maxCvss = Math.max(cvssA, cvssB);
  if (maxCvss < 0 || worst.cvssScore === maxCvss) return worst;
  return { ...worst, cvssScore: maxCvss };
}

export function evaluateScanPolicy(
  findings: readonly NormalizedFinding[],
  policy: ScanPolicyRules | null | undefined,
): ScanPolicyEvaluation {
  const { highest, maxCvss } = summarizeFindings(findings);
  const threshold = policy?.blockOnSeverity ?? "low";
  const denyLicenses = policy?.denyLicenses ?? [];
  const reasons = {
    severityViolates: findings.length > 0 && SEVERITY_ORDER[highest] >= SEVERITY_ORDER[threshold],
    malwareViolates:
      (policy?.blockOnMalware ?? "true") !== "false" &&
      findings.some((finding) => finding.type === "malware"),
    cvssViolates: policy?.maxCvss != null && maxCvss > policy.maxCvss,
    licenseViolates:
      denyLicenses.length > 0 &&
      findings.some(
        (finding) =>
          finding.type === "license" && !!finding.title && denyLicenses.includes(finding.title),
      ),
  };
  const violates =
    reasons.severityViolates ||
    reasons.malwareViolates ||
    reasons.cvssViolates ||
    reasons.licenseViolates;
  const mode = policy?.mode ?? "audit";

  return {
    highest,
    maxCvss,
    mode,
    threshold,
    reasons,
    state: violates ? (mode === "enforce" ? "blocked" : "quarantined") : "clean",
  };
}

function summarizeFindings(findings: readonly NormalizedFinding[]): {
  highest: Severity;
  maxCvss: number;
} {
  let highest: Severity = "unknown";
  let maxCvss = 0;
  for (const finding of findings) {
    highest = maxSeverity(highest, finding.severity);
    if (typeof finding.cvssScore === "number") {
      maxCvss = Math.max(maxCvss, finding.cvssScore);
    }
  }
  return { highest, maxCvss };
}
