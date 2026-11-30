// Scan report export: one Markdown document built from the scan + findings, downloadable as
// .md, and rendered to a print-styled page for "Save as PDF". Pure client-side - no new
// dependency, nothing leaves the browser.

import type { Finding, Scan } from "../api/types";
import { RUNG_LABELS, SEVERITY_ORDER, cweUrl, locationOf } from "./labels";

const ordered = (findings: Finding[]): Finding[] =>
  [...findings].sort(
    (a, b) =>
      SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity) ||
      b.rung - a.rung,
  );

const fence = (code: string, lang = ""): string => {
  // A fence longer than any backtick run inside the code, so embedded ``` cannot close it.
  const longest = Math.max(2, ...(code.match(/`+/g) ?? []).map((m) => m.length));
  const ticks = "`".repeat(longest + 1);
  return `${ticks}${lang}\n${code.replace(/\n$/, "")}\n${ticks}`;
};

const oneLine = (text: string): string => text.replace(/\s+/g, " ").trim();

// Model-written prose: escape line-leading Markdown markers so a stray ``` or "#" in a
// description cannot open a fence/heading that swallows the rest of the report.
const prose = (text: string): string =>
  text.replace(/^(\s*)([`~#|>-])/gm, "$1\\$2").replace(/^(\s*\d+)\./gm, "$1\\.");

export function reportTitle(scan: Scan): string {
  return `ONO scan report — ${scan.target_name ?? scan.target_id}`;
}

export function reportFilename(scan: Scan, ext: "md" | "pdf"): string {
  const name = (scan.target_name ?? scan.target_id).replace(/[^\w.-]+/g, "_");
  return `ono-${name}-${scan.scan_id}.${ext}`;
}

export function buildMarkdown(scan: Scan, findings: Finding[]): string {
  const out: string[] = [];
  const verified = findings.filter((f) => f.verified).length;
  out.push(`# ${reportTitle(scan)}`, "");
  out.push(
    `- **Scan:** \`${scan.scan_id}\``,
    `- **Status:** ${scan.status}`,
    `- **Started:** ${scan.started_at ?? scan.created_at}`,
    `- **Completed:** ${scan.completed_at ?? "—"}`,
    `- **Model backend:** ${scan.model_backend}`,
    `- **Findings:** ${findings.length} (${verified} verified, ${findings.length - verified} unproven)`,
    "",
  );
  if (scan.message) out.push(`> ${oneLine(scan.message)}`, "");

  if (scan.pipeline.length) {
    out.push("## Pipeline", "", "| Stage | Status | Duration | Summary |", "|---|---|---|---|");
    for (const st of scan.pipeline) {
      const summary = oneLine(st.summary).replace(/\|/g, "\\|");
      out.push(`| ${st.stage} | ${st.status} | ${(st.duration_ms / 1000).toFixed(1)} s | ${summary} |`);
    }
    out.push("");
  }

  out.push("## Findings", "");
  if (!findings.length) out.push("_No findings._", "");
  if (findings.length) {
    out.push("| # | Severity | CWE | Location | Rung | Verified |", "|---|---|---|---|---|---|");
    ordered(findings).forEach((f, i) => {
      out.push(
        `| ${i + 1} | ${f.severity} | ${f.cwe} | \`${locationOf(f.file, f.line_range)}\` | ` +
          `${f.rung} · ${RUNG_LABELS[f.rung]} | ${f.verified ? "yes" : "no"} |`,
      );
    });
    out.push("");
  }

  ordered(findings).forEach((f, i) => {
    out.push(`### ${i + 1}. ${oneLine(f.title)}`, "");
    out.push(
      `- **Severity:** ${f.severity}`,
      `- **CWE:** [${f.cwe}](${cweUrl(f.cwe)})`,
      `- **Location:** \`${locationOf(f.file, f.line_range)}\``,
      `- **Rung:** ${f.rung}/5 — ${RUNG_LABELS[f.rung]}`,
      `- **Verified:** ${f.verified ? "yes (proven by the deterministic verifier)" : "no (model-asserted)"}`,
      `- **Confidence:** ${Math.round(f.confidence * 100)}%`,
      "",
    );
    if (f.description) out.push(prose(f.description), "");
    if (f.trace.length) {
      out.push("**Source → sink trace**", "");
      f.trace.forEach((t, n) => {
        const note = t.note ? ` — ${oneLine(t.note)}` : "";
        out.push(`${n + 1}. \`${t.file}:${t.line}\` \`${oneLine(t.symbol)}\`${note}`);
      });
      out.push("");
    }
    const checks = f.verification?.checks ?? [];
    if (checks.length) {
      out.push("**Verification**", "");
      for (const c of checks) out.push(`- ${c.name}: **${c.status}** — ${oneLine(c.detail)}`);
      out.push("");
    }
    if (f.verification?.poc) {
      const label = f.verified ? "Proof of concept" : "Last proof attempt (did not reach the sink)";
      out.push(`**${label}**`, "", fence(f.verification.poc), "");
    }
    if (f.patch_diff) out.push("**Proposed patch**", "", fence(f.patch_diff, "diff"), "");
    if (f.detection_rule) out.push("**Detection rule**", "", fence(f.detection_rule), "");
  });

  if (scan.events.length) {
    out.push("## Activity log", "");
    for (const e of scan.events) out.push(`- \`${e.at}\` ${oneLine(e.message)}`);
    out.push("");
  }
  return out.join("\n");
}

// --- Markdown -> HTML for the print view ----------------------------------------------
// Only the constructs buildMarkdown emits (headings, lists, tables, fences, quotes, inline
// code/bold/links), so a full Markdown parser is not needed. Everything is escaped first.

const esc = (s: string): string =>
  s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");

function inline(text: string): string {
  const codes: string[] = [];
  let s = text.replace(/`([^`]+)`/g, (_m, c: string) => {
    codes.push(`<code>${esc(c)}</code>`);
    return `\u0000${codes.length - 1}\u0000`;
  });
  s = esc(s)
    .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
    .replace(/(^|\s)_([^_]+)_(?=\s|$)/g, "$1<em>$2</em>")
    .replace(/\[([^\]]+)\]\((https?:[^)\s]+)\)/g, '<a href="$2">$1</a>');
  return s.replace(/\u0000(\d+)\u0000/g, (_m, i: string) => codes[Number(i)]);
}

export function markdownToHtml(md: string): string {
  const lines = md.split("\n");
  const html: string[] = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i];
    const fenceOpen = /^(`{3,})(\w*)$/.exec(line);
    if (fenceOpen && lines.indexOf(fenceOpen[1], i + 1) > i) {
      const body: string[] = [];
      i++;
      while (i < lines.length && lines[i] !== fenceOpen[1]) body.push(lines[i++]);
      i++;
      html.push(`<pre><code>${esc(body.join("\n"))}</code></pre>`);
      continue;
    }
    const h = /^(#{1,3}) (.*)$/.exec(line);
    if (h) {
      html.push(`<h${h[1].length}>${inline(h[2])}</h${h[1].length}>`);
      i++;
      continue;
    }
    if (line.startsWith("|")) {
      const rows: string[][] = [];
      while (i < lines.length && lines[i].startsWith("|")) {
        const cells = lines[i]
          .slice(1, -1)
          .split(/(?<!\\)\|/)
          .map((c) => c.trim().replace(/\\\|/g, "|"));
        if (!cells.every((c) => /^-+$/.test(c))) rows.push(cells);
        i++;
      }
      const [head, ...body] = rows;
      html.push(
        "<table><thead><tr>" +
          head.map((c) => `<th>${inline(c)}</th>`).join("") +
          "</tr></thead><tbody>" +
          body.map((r) => "<tr>" + r.map((c) => `<td>${inline(c)}</td>`).join("") + "</tr>").join("") +
          "</tbody></table>",
      );
      continue;
    }
    const list = /^(- |\d+\. )/;
    if (list.test(line)) {
      const tag = line.startsWith("- ") ? "ul" : "ol";
      const items: string[] = [];
      while (i < lines.length && list.test(lines[i])) {
        items.push(`<li>${inline(lines[i].replace(list, ""))}</li>`);
        i++;
      }
      html.push(`<${tag}>${items.join("")}</${tag}>`);
      continue;
    }
    if (line.startsWith("> ")) {
      html.push(`<blockquote>${inline(line.slice(2))}</blockquote>`);
      i++;
      continue;
    }
    if (line.trim()) html.push(`<p>${inline(line.replace(/\\([`~#|>.-])/g, "$1"))}</p>`);
    i++;
  }
  return html.join("\n");
}

const PRINT_CSS = `
  @page { margin: 18mm 16mm; }
  body { font: 11pt/1.5 Inter, -apple-system, "Segoe UI", sans-serif; color: #1f1d1a; max-width: 180mm; margin: 0 auto; }
  h1 { font-size: 20pt; margin: 0 0 8pt; } h2 { font-size: 14pt; margin: 18pt 0 6pt; border-bottom: 1px solid #ddd; padding-bottom: 3pt; }
  h3 { font-size: 12pt; margin: 16pt 0 4pt; break-after: avoid; }
  code, pre { font: 9pt/1.4 "IBM Plex Mono", ui-monospace, Menlo, monospace; }
  pre { background: #f6f4ef; border: 1px solid #e4e0d6; border-radius: 4px; padding: 6pt 8pt; white-space: pre-wrap; word-break: break-word; break-inside: avoid; }
  table { border-collapse: collapse; width: 100%; font-size: 9.5pt; margin: 4pt 0 8pt; }
  th, td { border: 1px solid #ddd; padding: 3pt 5pt; text-align: left; vertical-align: top; }
  th { background: #f6f4ef; } blockquote { margin: 6pt 0; padding-left: 8pt; border-left: 3px solid #c96442; color: #555; }
  a { color: #c96442; } ul, ol { padding-left: 16pt; }
`;

export function buildPrintHtml(scan: Scan, findings: Finding[]): string {
  return (
    `<!DOCTYPE html><html><head><meta charset="utf-8"><title>${esc(reportFilename(scan, "pdf"))}</title>` +
    `<style>${PRINT_CSS}</style></head><body>${markdownToHtml(buildMarkdown(scan, findings))}</body></html>`
  );
}

export function downloadText(filename: string, text: string, type: string): void {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

// "Export PDF": the browser's own print-to-PDF on a hidden iframe holding the print view, so
// it works without a popup permission and adds no PDF library to the bundle.
export function printReport(scan: Scan, findings: Finding[]): void {
  const frame = document.createElement("iframe");
  frame.setAttribute("aria-hidden", "true");
  frame.style.cssText = "position:fixed;right:0;bottom:0;width:0;height:0;border:0";
  document.body.appendChild(frame);
  const doc = frame.contentDocument;
  const win = frame.contentWindow;
  if (!doc || !win) {
    frame.remove();
    return;
  }
  doc.open();
  doc.write(buildPrintHtml(scan, findings));
  doc.close();
  const cleanup = () => setTimeout(() => frame.remove(), 500);
  win.addEventListener("afterprint", cleanup, { once: true });
  setTimeout(() => {
    win.focus();
    win.print();
  }, 50);
}
