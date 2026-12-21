import { describe, expect, it } from "vitest";
import { formatMarkdown } from "../src/report/markdown.js";
import { computeScore } from "../src/score.js";
import type { Finding, ScanResult } from "../src/types.js";

const result = (findings: Finding[]): ScanResult => ({
  tool: { name: "leakboy", version: "0.0.0" },
  target: "https://app.example",
  mode: "url",
  startedAt: "2026-01-01T00:00:00.000Z",
  durationMs: 1,
  score: computeScore(findings),
  findings,
  checks: [],
  detected: { supabase: [], firebase: [], frameworks: [] },
  stats: { requests: 1, scripts: 0, sourceMaps: 0, bytes: 0 },
  errors: [],
});

// Pemisah sel tabel GFM: pipa yang tidak didahului garis miring terbalik yang belum terpakai.
const cellBreaks = (row: string) => {
  let n = 0;
  for (let i = 0; i < row.length; i++) {
    if (row[i] === "\\") i++;
    else if (row[i] === "|") n++;
  }
  return n;
};

describe("formatMarkdown", () => {
  // Nama tabel/bucket dan path source map berasal dari situs yang dipindai.
  const hostile: Finding = {
    ruleId: "supabase/table-readable",
    severity: "critical",
    category: "supabase",
    title: 'Table "a\\| x | <img src=//evil.test/p> [klik](//evil.test) `x`" is readable\nby anyone',
    detail: "detail",
    location: "https://sb.example/rest/v1/t\\|`x`|<b>",
    evidence: "ab``cd`ef",
  };
  const md = formatMarkdown(result([hostile]));
  const row = md.split("\n").find((l) => l.startsWith("| 🔴")) ?? "";

  it("keeps attacker text inside its table cell", () => {
    expect(cellBreaks(row)).toBe(4);
  });

  it("does not let attacker text inject HTML or links", () => {
    expect(md).not.toContain("<img");
    expect(md).toContain("&lt;img src=//evil.test/p&gt;");
    expect(row).toContain("\\[klik\\]");
  });

  it("wraps code spans in a fence longer than any backtick run", () => {
    expect(md).toContain("Evidence (masked): ```ab``cd`ef```");
  });

  it("keeps each finding on one line", () => {
    expect(md.split("\n").filter((l) => l.includes("by anyone"))).toHaveLength(2);
  });

  it("leaves backslashes in local file paths readable", () => {
    const local = formatMarkdown(result([{ ...hostile, location: "C:\\app\\.env" }]));
    expect(local).toContain("| `C:\\app\\.env` |");
  });
});
