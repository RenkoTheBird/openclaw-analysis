#!/usr/bin/env node

import { spawn, spawnSync } from "node:child_process";
import fs, { mkdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseFlagArgs, booleanFlag, stringFlag, stringListFlag } from "./scripts/lib/arg-utils.mjs";
import { runAsScript } from "./scripts/lib/ts-guard-utils.mjs";

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)));

/** Fast default: one ruleset + main TS/JS surfaces only (avoids huge app trees). */
const fastDefaultScanPaths = ["src", "extensions"];
/** Wider scan when --full is passed. */
const fullDefaultScanPaths = ["src", "extensions", "apps", "scripts", "ui"];

const defaultOutputPath = ".artifacts/security/static-analysis-report.md";

/** Single pack for default runs; use --full for additional Semgrep packs. */
const fastSemgrepConfigs = ["p/security-audit"];
const fullSemgrepConfigs = ["p/security-audit", "p/secrets", "p/owasp-top-ten"];

const semgrepExcludeGlobs = [
  "**/node_modules/**",
  "**/dist/**",
  "**/build/**",
  "**/.artifacts/**",
  "**/coverage/**",
  "**/.git/**",
];

const severityOrder = ["INFO", "WARNING", "ERROR"];
const severityRank = new Map(severityOrder.map((severity, index) => [severity, index]));

const cveRegex = /CVE-\d{4}-\d+/gi;

const vulnCategoryMap = [
  {
    type: "Command Injection",
    patterns: [/command/i, /shell/i, /exec/i, /subprocess/i, /os\.system/i],
  },
  {
    type: "Path Traversal",
    patterns: [/path.traversal/i, /directory.traversal/i, /zip.slip/i, /file.path/i],
  },
  {
    type: "SSRF",
    patterns: [/ssrf/i, /server.side.request.forgery/i, /url.open/i],
  },
  {
    type: "Insecure Crypto",
    patterns: [/crypto/i, /md5/i, /sha1/i, /weak.cipher/i, /insecure.random/i],
  },
  {
    type: "Auth and Session",
    patterns: [/auth/i, /session/i, /jwt/i, /token/i, /cookie/i],
  },
  {
    type: "Injection",
    patterns: [/sql/i, /nosql/i, /injection/i, /xss/i, /template.injection/i],
  },
  {
    type: "Secrets Exposure",
    patterns: [/secret/i, /credential/i, /password/i, /private.key/i, /api.key/i],
  },
  {
    type: "Deserialization",
    patterns: [/deserialize/i, /pickle/i, /unsafe.load/i, /yaml.load/i],
  },
];

const typeDescriptions = {
  "Command Injection": "Potential untrusted input reaches command or shell execution boundaries.",
  "Path Traversal": "Potential untrusted path handling could escape intended file boundaries.",
  SSRF: "Potential untrusted network target handling may allow unexpected outbound requests.",
  "Insecure Crypto": "Potential weak cryptographic primitive, mode, or randomness usage.",
  "Auth and Session": "Potential authentication/session handling weakness.",
  Injection: "Potential query, template, or script injection risk.",
  "Secrets Exposure": "Potential hardcoded or exposed credentials and sensitive material.",
  Deserialization: "Potential unsafe parsing or object materialization from untrusted input.",
  Other: "Finding did not match a specific vulnerability category mapping.",
};

function normalizePath(value) {
  return value.split(path.sep).join("/");
}

function toRepoRelative(filePath) {
  const absolute = path.resolve(repoRoot, filePath);
  const relative = path.relative(repoRoot, absolute);
  return normalizePath(relative);
}

function normalizeSeverity(value) {
  const normalized = String(value ?? "").trim().toUpperCase();
  return severityRank.has(normalized) ? normalized : "WARNING";
}

function severityAtLeast(candidate, minimum) {
  const candidateRank = severityRank.get(normalizeSeverity(candidate)) ?? 1;
  const minimumRank = severityRank.get(normalizeSeverity(minimum)) ?? 1;
  return candidateRank >= minimumRank;
}

function matchesAnyPattern(value, patterns) {
  return patterns.some((pattern) => pattern.test(value));
}

/** Extract CVE identifiers from arbitrary text (messages, URLs, metadata). */
export function extractCveIds(text) {
  if (text == null || typeof text !== "string") {
    return [];
  }
  const matches = text.match(cveRegex);
  if (!matches?.length) {
    return [];
  }
  const unique = new Set(matches.map((m) => m.toUpperCase()));
  return [...unique].toSorted();
}

function collectStringsFromMetadata(value, out = []) {
  if (value == null) {
    return out;
  }
  if (typeof value === "string") {
    out.push(value);
    return out;
  }
  if (typeof value === "number" || typeof value === "boolean") {
    out.push(String(value));
    return out;
  }
  if (Array.isArray(value)) {
    for (const item of value) {
      collectStringsFromMetadata(item, out);
    }
    return out;
  }
  if (typeof value === "object") {
    for (const v of Object.values(value)) {
      collectStringsFromMetadata(v, out);
    }
  }
  return out;
}

export function classifyVulnerabilityType(ruleId, message) {
  const haystack = `${ruleId ?? ""} ${message ?? ""}`;
  for (const category of vulnCategoryMap) {
    if (matchesAnyPattern(haystack, category.patterns)) {
      return category.type;
    }
  }
  return "Other";
}

function parseSemgrepJson(stdout) {
  try {
    return JSON.parse(stdout);
  } catch (error) {
    throw new Error(`Failed to parse Semgrep JSON output: ${error instanceof Error ? error.message : String(error)}`);
  }
}

function collectImportsByFile(files) {
  const importsByFile = new Map();
  const importRegex = /\b(?:import|export)\b[^"'`]*?\bfrom\s+["'`]([^"'`]+)["'`]|require\(\s*["'`]([^"'`]+)["'`]\s*\)/g;
  for (const file of files) {
    const absolute = path.resolve(repoRoot, file);
    if (!fs.existsSync(absolute)) {
      continue;
    }
    let content = "";
    try {
      content = fs.readFileSync(absolute, "utf8");
    } catch {
      continue;
    }
    const libraries = new Set();
    for (const match of content.matchAll(importRegex)) {
      const importPath = match[1] ?? match[2] ?? "";
      if (importPath.length === 0 || importPath.startsWith(".") || importPath.startsWith("/")) {
        continue;
      }
      libraries.add(importPath);
    }
    importsByFile.set(file, [...libraries].toSorted((left, right) => left.localeCompare(right)));
  }
  return importsByFile;
}

function semgrepMetadataFields(result) {
  const metadata = result?.extra?.metadata;
  if (!metadata || typeof metadata !== "object") {
    return { cwe: null, owasp: null, references: [], category: null, technology: [] };
  }
  const cweRaw = metadata.cwe;
  const cwe =
    Array.isArray(cweRaw) ? cweRaw.map(String).join(", ") : cweRaw != null ? String(cweRaw) : null;
  const owaspRaw = metadata.owasp;
  const owasp =
    Array.isArray(owaspRaw) ? owaspRaw.map(String).join(", ") : owaspRaw != null ? String(owaspRaw) : null;
  const category = metadata.category != null ? String(metadata.category) : null;
  const technology = Array.isArray(metadata.technology)
    ? metadata.technology.map(String)
    : metadata.technology != null
      ? [String(metadata.technology)]
      : [];
  const references = Array.isArray(metadata.references)
    ? metadata.references.filter((r) => typeof r === "string")
    : [];
  return { cwe, owasp, references, category, technology };
}

export function normalizeSemgrepResults(semgrepData, options = {}) {
  const minimumSeverity = normalizeSeverity(options.minimumSeverity ?? "WARNING");
  const allowedTypes = options.allowedTypes ? new Set(options.allowedTypes) : null;
  const results = Array.isArray(semgrepData?.results) ? semgrepData.results : [];
  const filePaths = new Set(
    results
      .map((result) => result?.path)
      .filter((value) => typeof value === "string" && value.length > 0)
      .map((value) => toRepoRelative(value)),
  );
  const importsByFile = collectImportsByFile(filePaths);
  const findings = [];
  for (const result of results) {
    const ruleId = String(result?.check_id ?? "unknown.rule");
    const message = String(result?.extra?.message ?? "").trim() || "No Semgrep message available.";
    const severity = normalizeSeverity(result?.extra?.severity);
    if (!severityAtLeast(severity, minimumSeverity)) {
      continue;
    }
    const vulnType = classifyVulnerabilityType(ruleId, message);
    if (allowedTypes && !allowedTypes.has(vulnType)) {
      continue;
    }
    const repoPath = toRepoRelative(String(result?.path ?? ""));
    const line = Number.isFinite(result?.start?.line) ? result.start.line : 1;
    const libraries = importsByFile.get(repoPath) ?? [];
    const meta = semgrepMetadataFields(result);
    const metaBlob = collectStringsFromMetadata(result?.extra?.metadata).join("\n");
    const cveIds = extractCveIds(`${message}\n${ruleId}\n${metaBlob}\n${meta.references.join("\n")}`);
    findings.push({
      vulnType,
      ruleId,
      severity,
      message,
      path: repoPath,
      line,
      library: libraries[0] ?? null,
      libraries,
      cveIds,
      primaryCve: cveIds[0] ?? null,
      cwe: meta.cwe,
      owasp: meta.owasp,
      ruleCategory: meta.category,
      technology: meta.technology,
      references: meta.references,
    });
  }
  return findings.toSorted((left, right) => {
    const byType = left.vulnType.localeCompare(right.vulnType);
    if (byType !== 0) {
      return byType;
    }
    const bySeverity = (severityRank.get(right.severity) ?? 0) - (severityRank.get(left.severity) ?? 0);
    if (bySeverity !== 0) {
      return bySeverity;
    }
    const byPath = left.path.localeCompare(right.path);
    if (byPath !== 0) {
      return byPath;
    }
    return left.line - right.line;
  });
}

export function summarizeFindings(findings) {
  const byType = new Map();
  const bySeverity = new Map();
  const byFile = new Map();
  const byLibrary = new Map();
  const byCve = new Map();
  const byCwe = new Map();
  for (const finding of findings) {
    byType.set(finding.vulnType, (byType.get(finding.vulnType) ?? 0) + 1);
    bySeverity.set(finding.severity, (bySeverity.get(finding.severity) ?? 0) + 1);
    byFile.set(finding.path, (byFile.get(finding.path) ?? 0) + 1);
    if (finding.library) {
      byLibrary.set(finding.library, (byLibrary.get(finding.library) ?? 0) + 1);
    }
    for (const cve of finding.cveIds ?? []) {
      byCve.set(cve, (byCve.get(cve) ?? 0) + 1);
    }
    if (finding.cwe) {
      byCwe.set(finding.cwe, (byCwe.get(finding.cwe) ?? 0) + 1);
    }
  }
  return {
    totalFindings: findings.length,
    byType: [...byType.entries()].toSorted((left, right) => right[1] - left[1] || left[0].localeCompare(right[0])),
    bySeverity: [...bySeverity.entries()].toSorted(
      (left, right) =>
        (severityRank.get(right[0]) ?? -1) - (severityRank.get(left[0]) ?? -1) || left[0].localeCompare(right[0]),
    ),
    byFile: [...byFile.entries()].toSorted((left, right) => right[1] - left[1] || left[0].localeCompare(right[0])),
    byLibrary: [...byLibrary.entries()].toSorted(
      (left, right) => right[1] - left[1] || left[0].localeCompare(right[0]),
    ),
    byCve: [...byCve.entries()].toSorted((left, right) => right[1] - left[1] || left[0].localeCompare(right[0])),
    byCwe: [...byCwe.entries()].toSorted((left, right) => right[1] - left[1] || left[0].localeCompare(right[0])),
  };
}

function toDetailedSection(findings) {
  const groups = new Map();
  for (const finding of findings) {
    const current = groups.get(finding.vulnType) ?? [];
    current.push(finding);
    groups.set(finding.vulnType, current);
  }
  const lines = [];
  const sortedGroups = [...groups.entries()].toSorted((left, right) => right[1].length - left[1].length);
  for (const [type, groupedFindings] of sortedGroups) {
    lines.push(`### ${type}`);
    lines.push(`- Description: ${typeDescriptions[type] ?? typeDescriptions.Other}`);
    const severities = summarizeFindings(groupedFindings).bySeverity
      .map(([severity, count]) => `${severity}=${count}`)
      .join(", ");
    lines.push(`- Severity spread: ${severities || "None"}`);
    lines.push(`- Total findings: ${groupedFindings.length}`);
    lines.push("- Locations:");
    for (const finding of groupedFindings.slice(0, 25)) {
      const cvePart =
        finding.cveIds?.length > 0 ? ` | CVEs: \`${finding.cveIds.join("`, `")}\`` : "";
      const cwePart = finding.cwe ? ` | CWE: \`${finding.cwe}\`` : "";
      lines.push(
        `  - \`${finding.path}:${finding.line}\` | \`${finding.severity}\` | \`${finding.ruleId}\`${cvePart}${cwePart} | ${finding.message}`,
      );
    }
    if (groupedFindings.length > 25) {
      lines.push(`  - ... ${groupedFindings.length - 25} more finding(s) omitted for brevity`);
    }
    lines.push("");
  }
  return lines.join("\n").trim();
}

function markdownDependencySection(depAdvisories) {
  if (!depAdvisories.length) {
    return "- No dependency vulnerabilities reported by the lockfile audit (or audit was skipped / unavailable).\n";
  }
  const lines = [];
  for (const adv of depAdvisories.slice(0, 200)) {
    const cves = adv.cves.length > 0 ? adv.cves.map((c) => `\`${c}\``).join(", ") : "`(no CVE id)`";
    const urls = adv.urls.length > 0 ? ` — ${adv.urls.map((u) => `<${u}>`).join(" ")}` : "";
    lines.push(
      `- **${adv.name}** (${adv.severity}) — affected: \`${adv.range}\` — CVEs: ${cves} — ${adv.title}${urls}`,
    );
  }
  if (depAdvisories.length > 200) {
    lines.push(`- ... ${depAdvisories.length - 200} more advisory row(s) omitted`);
  }
  return `${lines.join("\n")}\n`;
}

function markdownSemgrepCveSection(findings) {
  const withCve = findings.filter((f) => f.cveIds?.length > 0);
  if (withCve.length === 0) {
    return "- No Semgrep findings included an explicit CVE identifier in rule metadata or messages.\n";
  }
  const byCve = new Map();
  for (const f of withCve) {
    for (const cve of f.cveIds) {
      const list = byCve.get(cve) ?? [];
      list.push(f);
      byCve.set(cve, list);
    }
  }
  const lines = [];
  for (const [cve, list] of [...byCve.entries()].toSorted((a, b) => a[0].localeCompare(b[0]))) {
    lines.push(`### ${cve} (Semgrep)`);
    lines.push(`- Occurrences: **${list.length}**`);
    for (const f of list.slice(0, 15)) {
      lines.push(`  - \`${f.path}:${f.line}\` | \`${f.severity}\` | \`${f.ruleId}\` | ${f.message}`);
    }
    if (list.length > 15) {
      lines.push(`  - ... ${list.length - 15} more`);
    }
    lines.push("");
  }
  return lines.join("\n").trim() + "\n";
}

export function buildMarkdownReport({
  findings,
  summary,
  scanPaths,
  semgrepConfigs,
  durationMs,
  minimumSeverity,
  dependencyAudit = null,
  auditDurationMs = 0,
}) {
  const depCount = dependencyAudit?.advisories?.length ?? 0;
  const depCveTotal = dependencyAudit?.totalCveReferences ?? 0;

  const headerLines = [
    "# OpenClaw Static Security Analysis",
    "",
    "## Executive Totals",
    `- Semgrep findings: **${summary.totalFindings}**`,
    `- Dependency advisories (lockfile audit): **${depCount}** (CVE references counted: **${depCveTotal}**)`,
    `- Scan paths: ${scanPaths.map((item) => `\`${item}\``).join(", ")}`,
    `- Semgrep rulesets: ${semgrepConfigs.map((item) => `\`${item}\``).join(", ")}`,
    `- Minimum Semgrep severity included: \`${minimumSeverity}\``,
    `- Semgrep scan duration: ${Math.max(0, durationMs)} ms`,
    `- Dependency audit duration: ${Math.max(0, auditDurationMs)} ms`,
    "",
    "## Dependency CVEs and advisories (pnpm / npm audit)",
    "",
    markdownDependencySection(dependencyAudit?.advisories ?? []),
    "## Semgrep findings linked to CVE identifiers",
    "",
    markdownSemgrepCveSection(findings),
    "## Semgrep: findings by CWE (where provided)",
  ];
  if (summary.byCwe.length === 0) {
    headerLines.push("- None\n");
  } else {
    for (const [cwe, count] of summary.byCwe) {
      headerLines.push(`- \`${cwe}\`: **${count}**`);
    }
    headerLines.push("");
  }
  headerLines.push("## Semgrep: findings by CVE (metadata/message)", "");
  if (summary.byCve.length === 0) {
    headerLines.push("- None\n");
  } else {
    for (const [cve, count] of summary.byCve) {
      headerLines.push(`- \`${cve}\`: **${count}**`);
    }
    headerLines.push("");
  }
  headerLines.push("## Findings By Vulnerability Type (rolled-up)", "");
  if (summary.byType.length === 0) {
    headerLines.push("- No findings detected.");
  } else {
    for (const [type, count] of summary.byType) {
      headerLines.push(`- ${type}: **${count}**`);
    }
  }
  headerLines.push("", "## Findings By Severity", "");
  if (summary.bySeverity.length === 0) {
    headerLines.push("- No findings detected.");
  } else {
    for (const [severity, count] of summary.bySeverity) {
      headerLines.push(`- ${severity}: **${count}**`);
    }
  }
  headerLines.push("", "## Detailed Findings By Type", "");
  headerLines.push(toDetailedSection(findings));
  headerLines.push("", "## Affected Files", "");
  if (summary.byFile.length === 0) {
    headerLines.push("- None");
  } else {
    for (const [file, count] of summary.byFile) {
      headerLines.push(`- \`${file}\`: ${count}`);
    }
  }
  headerLines.push("", "## Affected Libraries (import heuristics)", "");
  if (summary.byLibrary.length === 0) {
    headerLines.push("- None detected from file import context.");
  } else {
    for (const [library, count] of summary.byLibrary) {
      headerLines.push(`- \`${library}\`: ${count}`);
    }
  }
  return `${headerLines.join("\n").trim()}\n`;
}

function parseCommaList(value) {
  return value
    .split(",")
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

function parseArgs(argv) {
  const args = {
    output: defaultOutputPath,
    severity: "WARNING",
    failOn: "",
    includeLow: false,
    full: false,
    noAudit: false,
    quietSemgrep: false,
    semgrepBin: process.env.SEMGREP_BIN?.trim() || "semgrep",
    types: [],
    paths: [],
    semgrepConfig: [],
  };
  parseFlagArgs(argv, args, [
    stringFlag("--output", "output"),
    stringFlag("--severity", "severity"),
    stringFlag("--fail-on", "failOn"),
    stringFlag("--semgrep-bin", "semgrepBin"),
    stringListFlag("--types", "types"),
    stringListFlag("--paths", "paths"),
    stringListFlag("--semgrep-config", "semgrepConfig"),
    booleanFlag("--full", "full", true),
    booleanFlag("--no-audit", "noAudit", true),
    booleanFlag("--quiet-semgrep", "quietSemgrep", true),
    booleanFlag("--include-low", "includeLow", true),
  ]);
  const parsedTypes = args.types.flatMap(parseCommaList);
  const parsedPaths = args.paths.flatMap(parseCommaList);
  const parsedConfigs = args.semgrepConfig.flatMap(parseCommaList);
  const minimumSeverity = args.includeLow ? "INFO" : normalizeSeverity(args.severity);
  const semgrepConfigs =
    parsedConfigs.length > 0 ? parsedConfigs : args.full ? fullSemgrepConfigs : fastSemgrepConfigs;
  const defaultPaths = args.full ? fullDefaultScanPaths : fastDefaultScanPaths;
  return {
    ...args,
    minimumSeverity,
    parsedTypes,
    parsedPaths: parsedPaths.length > 0 ? parsedPaths : defaultPaths,
    semgrepConfigs,
    failOn: args.failOn ? normalizeSeverity(args.failOn) : "",
  };
}

function defaultLog(line, io) {
  const msg = typeof line === "string" ? line : String(line);
  const chunk = msg.endsWith("\n") ? msg : `${msg}\n`;
  if (io?.stdout?.write) {
    io.stdout.write(chunk);
    return;
  }
  process.stderr.write(chunk);
}

/**
 * Run Semgrep with JSON on stdout; stream stderr to the terminal for progress (unless quietSemgrep).
 */
function runSemgrepScanStreaming({ semgrepBin, scanPaths, configList, quietSemgrep, log, io }) {
  const excludeArgs = semgrepExcludeGlobs.flatMap((g) => ["--exclude", g]);
  const semgrepArgs = [
    "scan",
    "--json",
    "--metrics=off",
    ...excludeArgs,
    ...configList.flatMap((config) => ["--config", config]),
    ...scanPaths,
  ];

  log(`[semgrep] command: ${semgrepBin} ${semgrepArgs.map((a) => (/\s/.test(a) ? JSON.stringify(a) : a)).join(" ")}`);
  log("[semgrep] scanning (Semgrep progress appears below)…");

  return new Promise((resolve, reject) => {
    const child = spawn(semgrepBin, semgrepArgs, {
      cwd: repoRoot,
      env: { ...process.env, FORCE_COLOR: process.env.FORCE_COLOR ?? "1" },
      stdio: ["ignore", "pipe", "pipe"],
    });

    const stdoutChunks = [];
    child.stdout.on("data", (chunk) => {
      stdoutChunks.push(chunk);
    });

    child.stderr.on("data", (chunk) => {
      if (quietSemgrep) {
        return;
      }
      const sink = io?.stderr ?? process.stderr;
      sink.write(chunk);
    });

    child.on("error", (error) => {
      if (error?.code === "ENOENT") {
        reject(
          new Error(
            `Semgrep executable "${semgrepBin}" was not found. Install Semgrep or pass --semgrep-bin with a valid executable.`,
          ),
        );
        return;
      }
      reject(error);
    });

    child.on("close", (code) => {
      const stdout = Buffer.concat(stdoutChunks).toString("utf8");
      log(`[semgrep] finished (exit code ${code ?? "unknown"})`);
      // Semgrep commonly uses exit 1 when rule matches exist; 2+ often indicates a hard failure.
      const okCode = code === 0 || code === 1;
      if (!okCode && !stdout.trim()) {
        reject(
          new Error(
            `Semgrep exited with status ${code ?? "unknown"} and produced no JSON on stdout. Check messages above.`,
          ),
        );
        return;
      }
      resolve(parseSemgrepJson(stdout.trim() ? stdout : "{}"));
    });
  });
}

function tryParseJsonObject(text) {
  try {
    const v = JSON.parse(text);
    return typeof v === "object" && v !== null ? v : null;
  } catch {
    return null;
  }
}

/**
 * Parse `pnpm audit --json` or `npm audit --json` (npm v7+ "auditReport" / "vulnerabilities" shapes).
 */
export function parseLockfileAuditJson(parsed) {
  if (!parsed || typeof parsed !== "object") {
    return { advisories: [], totalCveReferences: 0 };
  }

  const advisories = [];
  let totalCveReferences = 0;

  const vulnerabilities = parsed.vulnerabilities;
  if (vulnerabilities && typeof vulnerabilities === "object") {
    for (const [name, entry] of Object.entries(vulnerabilities)) {
      if (!entry || typeof entry !== "object") {
        continue;
      }
      const severity = String(entry.severity ?? "unknown");
      const range = String(entry.range ?? entry.fixAvailable ?? "");
      const via = Array.isArray(entry.via) ? entry.via : [];
      const titles = [];
      const urls = [];
      const cves = new Set();

      for (const v of via) {
        if (typeof v === "string") {
          continue;
        }
        if (!v || typeof v !== "object") {
          continue;
        }
        const title = String(v.title ?? v.name ?? "");
        if (title) {
          titles.push(title);
        }
        const url = typeof v.url === "string" ? v.url : "";
        if (url) {
          urls.push(url);
        }
        for (const c of extractCveIds(`${title}\n${url}\n${JSON.stringify(v)}`)) {
          cves.add(c);
        }
      }

      const title = titles[0] || `Vulnerability in ${name}`;
      const cveList = [...cves].toSorted();
      totalCveReferences += cveList.length;
      advisories.push({
        name,
        severity,
        range,
        title,
        cves: cveList,
        urls: [...new Set(urls)].toSorted(),
      });
    }
  }

  advisories.sort((a, b) => {
    const sev = (s) => ({ critical: 4, high: 3, moderate: 2, low: 1, info: 0, unknown: -1 }[String(s).toLowerCase()] ?? -1);
    return sev(b.severity) - sev(a.severity) || a.name.localeCompare(b.name);
  });

  return { advisories, totalCveReferences };
}

function runLockfileAudit(log, io) {
  const tryCommands = [
    { cmd: "pnpm", args: ["audit", "--json"] },
    { cmd: "npm", args: ["audit", "--json"] },
  ];

  for (const { cmd, args } of tryCommands) {
    log(`[audit] trying \`${cmd} ${args.join(" ")}\` …`);
    const run = spawnSync(cmd, args, {
      cwd: repoRoot,
      encoding: "utf8",
      maxBuffer: 1024 * 1024 * 64,
      env: process.env,
    });
    if (run.error?.code === "ENOENT") {
      log(`[audit] \`${cmd}\` not found, skipping`);
      continue;
    }
    const combined = `${run.stdout ?? ""}${run.stderr ?? ""}`;
    const parsed = tryParseJsonObject(run.stdout ?? "") ?? tryParseJsonObject(combined);
    if (parsed) {
      log(`[audit] parsed JSON from \`${cmd}\` (exit ${run.status ?? "unknown"})`);
      return parseLockfileAuditJson(parsed);
    }
    log(`[audit] no JSON from \`${cmd}\` (exit ${run.status ?? "unknown"}); stderr snippet: ${String(run.stderr ?? "").slice(0, 200)}`);
  }

  log("[audit] giving up: install pnpm or npm and ensure the project has a lockfile.");
  return { advisories: [], totalCveReferences: 0 };
}

export async function main(argv = process.argv.slice(2), io) {
  const startedAt = Date.now();
  const args = parseArgs(argv);
  const log = (line) => defaultLog(line, io);

  log("[openclaw-security] Static analysis starting");
  log(
    `[openclaw-security] Mode: ${args.full ? "full (more Semgrep packs + wider paths)" : "fast (single Semgrep pack + src/extensions only)"}`,
  );
  log(`[openclaw-security] Semgrep configs: ${args.semgrepConfigs.join(", ")}`);
  log(`[openclaw-security] Paths: ${args.parsedPaths.join(", ")}`);

  let dependencyAudit = { advisories: [], totalCveReferences: 0 };
  const auditStarted = Date.now();
  if (!args.noAudit) {
    dependencyAudit = runLockfileAudit(log, io);
  } else {
    log("[audit] skipped (--no-audit)");
  }
  const auditDurationMs = Date.now() - auditStarted;

  const semgrepStarted = Date.now();
  const semgrepData = await runSemgrepScanStreaming({
    semgrepBin: args.semgrepBin,
    scanPaths: args.parsedPaths,
    configList: args.semgrepConfigs,
    quietSemgrep: args.quietSemgrep,
    log,
    io,
  });
  const semgrepDurationMs = Date.now() - semgrepStarted;

  const findings = normalizeSemgrepResults(semgrepData, {
    minimumSeverity: args.minimumSeverity,
    allowedTypes: args.parsedTypes.length > 0 ? args.parsedTypes : null,
  });
  const summary = summarizeFindings(findings);
  const markdown = buildMarkdownReport({
    findings,
    summary,
    scanPaths: args.parsedPaths,
    semgrepConfigs: args.semgrepConfigs,
    durationMs: semgrepDurationMs,
    minimumSeverity: args.minimumSeverity,
    dependencyAudit,
    auditDurationMs,
  });
  const absoluteOutputPath = path.resolve(repoRoot, args.output);
  mkdirSync(path.dirname(absoluteOutputPath), { recursive: true });
  fs.writeFileSync(absoluteOutputPath, markdown, "utf8");

  const writeStdout = (chunk) => {
    if (io?.stdout?.write) {
      io.stdout.write(chunk);
      return;
    }
    process.stdout.write(chunk);
  };

  writeStdout(`Wrote static security report to ${normalizePath(path.relative(repoRoot, absoluteOutputPath))}\n`);
  writeStdout(`Semgrep findings: ${summary.totalFindings}\n`);
  writeStdout(`Dependency advisories: ${dependencyAudit.advisories.length}\n`);

  if (args.failOn) {
    const failed =
      findings.some((finding) => severityAtLeast(finding.severity, args.failOn)) ||
      dependencyAudit.advisories.some((a) => severityAtLeast(mapAuditSeverityToSemgrep(a.severity), args.failOn));
    if (failed) {
      return 1;
    }
  }
  return 0;
}

function mapAuditSeverityToSemgrep(sev) {
  const s = String(sev).toLowerCase();
  if (s === "critical" || s === "high") {
    return "ERROR";
  }
  if (s === "moderate") {
    return "WARNING";
  }
  return "INFO";
}

runAsScript(import.meta.url, async (argv, io) => {
  const exitCode = await main(argv, io);
  if (!io && exitCode !== 0) {
    process.exit(exitCode);
  }
  return exitCode;
});
