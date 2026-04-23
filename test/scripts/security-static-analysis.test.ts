import { describe, expect, it } from "vitest";
import {
  buildMarkdownReport,
  classifyVulnerabilityType,
  extractCveIds,
  normalizeSemgrepResults,
  parseLockfileAuditJson,
  summarizeFindings,
} from "../../security-static-analysis.mjs";

describe("security-static-analysis extractCveIds", () => {
  it("dedupes and uppercases CVE ids", () => {
    expect(extractCveIds("See CVE-2024-1234 and cve-2024-1234 for CVE-2021-44228")).toEqual([
      "CVE-2021-44228",
      "CVE-2024-1234",
    ]);
  });
});

describe("security-static-analysis parseLockfileAuditJson", () => {
  it("extracts CVEs from npm-style vulnerability via entries", () => {
    const parsed = parseLockfileAuditJson({
      vulnerabilities: {
        lodash: {
          name: "lodash",
          severity: "high",
          range: "<4.17.21",
          via: [
            {
              title: "Prototype Pollution in lodash (CVE-2020-8203)",
              url: "https://github.com/advisories/GHSA-p6mc-m468-83gw",
            },
          ],
        },
      },
    });
    expect(parsed.advisories).toHaveLength(1);
    expect(parsed.advisories[0].cves).toContain("CVE-2020-8203");
    expect(parsed.totalCveReferences).toBeGreaterThanOrEqual(1);
  });
});

describe("security-static-analysis classifyVulnerabilityType", () => {
  it("maps known command execution signals", () => {
    expect(classifyVulnerabilityType("javascript.lang.security.audit.exec-detected", "unsafe exec")).toBe(
      "Command Injection",
    );
  });

  it("falls back to Other for unknown signals", () => {
    expect(classifyVulnerabilityType("custom.rule", "misc issue")).toBe("Other");
  });
});

describe("security-static-analysis normalizeSemgrepResults", () => {
  it("normalizes findings and filters by severity", () => {
    const semgrepData = {
      results: [
        {
          check_id: "javascript.lang.security.audit.exec-detected",
          path: "src/demo.ts",
          start: { line: 10 },
          extra: { message: "exec used", severity: "ERROR" },
        },
        {
          check_id: "javascript.lang.security.audit.weak-hash",
          path: "src/demo.ts",
          start: { line: 20 },
          extra: { message: "sha1 usage", severity: "INFO" },
        },
      ],
    };

    const findings = normalizeSemgrepResults(semgrepData, { minimumSeverity: "WARNING" });
    expect(findings).toHaveLength(1);
    expect(findings[0]).toMatchObject({
      vulnType: "Command Injection",
      ruleId: "javascript.lang.security.audit.exec-detected",
      severity: "ERROR",
      path: "src/demo.ts",
      line: 10,
      cveIds: [],
    });
  });

  it("pulls CVE and CWE from Semgrep metadata when present", () => {
    const semgrepData = {
      results: [
        {
          check_id: "some.rule",
          path: "src/x.ts",
          start: { line: 1 },
          extra: {
            message: "Risk — see CVE-2023-12345",
            severity: "ERROR",
            metadata: {
              cwe: "CWE-79: Cross-site Scripting (XSS)",
              references: ["https://example.com/cve/CVE-2023-99999"],
            },
          },
        },
      ],
    };
    const findings = normalizeSemgrepResults(semgrepData, { minimumSeverity: "WARNING" });
    expect(findings[0].cveIds.sort()).toEqual(["CVE-2023-12345", "CVE-2023-99999"].sort());
    expect(findings[0].cwe).toContain("CWE-79");
  });
});

describe("security-static-analysis report generation", () => {
  it("creates quantitative markdown sections", () => {
    const findings = [
      {
        vulnType: "Command Injection",
        ruleId: "rule.exec",
        severity: "ERROR",
        message: "exec risk",
        path: "src/a.ts",
        line: 4,
        library: "child_process",
        libraries: ["child_process"],
      },
      {
        vulnType: "Secrets Exposure",
        ruleId: "rule.secret",
        severity: "WARNING",
        message: "hardcoded secret",
        path: "src/b.ts",
        line: 8,
        library: null,
        libraries: [],
      },
    ];

    const summary = summarizeFindings(findings);
    const markdown = buildMarkdownReport({
      findings,
      summary,
      scanPaths: ["src"],
      semgrepConfigs: ["p/security-audit"],
      durationMs: 42,
      minimumSeverity: "WARNING",
      dependencyAudit: { advisories: [], totalCveReferences: 0 },
      auditDurationMs: 0,
    });

    expect(markdown).toContain("## Executive Totals");
    expect(markdown).toContain("Semgrep findings: **2**");
    expect(markdown).toContain("## Findings By Vulnerability Type");
    expect(markdown).toContain("Command Injection: **1**");
    expect(markdown).toContain("Secrets Exposure: **1**");
    expect(markdown).toContain("## Affected Files");
    expect(markdown).toContain("`src/a.ts`");
    expect(markdown).toContain("## Affected Libraries");
    expect(markdown).toContain("`child_process`");
  });
});
