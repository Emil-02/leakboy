import type { ScanResult, Severity } from "../types.js";

const ICON: Record<Severity, string> = {
  critical: "🔴 Critical",
  high: "🟠 High",
  medium: "🟡 Medium",
  low: "🔵 Low",
  info: "⚪ Info",
};

// Judul dan lokasi memuat teks dari situs yang dipindai (nama tabel, bucket,
// path source map), jadi teks itu tidak boleh bisa mengubah struktur tabel
// atau menyisipkan HTML/Markdown ke laporan.
const oneLine = (s: string) => s.replace(/\r\n?|\n/g, " ");
const html = (s: string) => oneLine(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
const esc = (s: string) => html(s).replace(/[\\`*_[\]|~]/g, "\\$&");
const code = (s: string) => {
  const text = oneLine(s);
  const longest = Math.max(0, ...(text.match(/`+/g) ?? []).map((run) => run.length));
  const fence = "`".repeat(longest + 1);
  const pad = text.startsWith("`") || text.endsWith("`") ? " " : "";
  return fence + pad + text + pad + fence;
};
// Di dalam tabel GFM, pipa tetap memisahkan sel meski berada di code span, dan
// garis miring terbalik tepat sebelum pipa ikut dipasangkan dengannya.
const cell = (s: string) => s.replace(/(\\*)\|/g, "$1$1\\|");

export function formatMarkdown(result: ScanResult): string {
  const { score, grade } = result.score;
  const out: string[] = [];
  out.push(`## 🤠 leakboy: ${grade} (${score}/100)`);
  out.push("");
  out.push(`Target: ${code(result.target)} · ${result.findings.length} finding(s) · ${result.stats.requests} request(s) · leakboy v${result.tool.version}`);
  out.push("");
  if (!result.findings.length) {
    out.push("✅ No leaks found.");
  } else {
    out.push("| Severity | Finding | Where |");
    out.push("|---|---|---|");
    for (const f of result.findings) {
      out.push(`| ${ICON[f.severity]} | ${esc(f.title)} | ${f.location ? cell(code(f.location)) : ""} |`);
    }
    out.push("");
    for (const f of result.findings.filter((x) => x.severity !== "info")) {
      // Baris <details> membuka blok HTML, jadi isinya di-escape sebagai HTML.
      out.push(`<details><summary><b>${ICON[f.severity]}</b> ${html(f.title)}</summary>`);
      out.push("");
      out.push(f.detail);
      if (f.evidence) out.push(`\nEvidence (masked): ${code(f.evidence)}`);
      if (f.fix) out.push(`\n**Fix**\n\n${f.fix}`);
      if (f.links?.length) out.push(`\n${f.links.map((l) => `- ${l}`).join("\n")}`);
      out.push("\n</details>\n");
    }
  }
  const passed = result.checks.filter((c) => c.status === "pass");
  if (passed.length) out.push(`\nPassed: ${passed.map((c) => `✅ ${c.title}`).join(" · ")}`);
  out.push("");
  return out.join("\n");
}
