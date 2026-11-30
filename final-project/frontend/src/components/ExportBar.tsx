import type { Finding, Scan } from "../api/types";
import { buildMarkdown, downloadText, printReport, reportFilename } from "../lib/report";

export function ExportBar({ scan, findings }: { scan: Scan; findings: Finding[] }) {
  return (
    <div className="flex flex-wrap items-center justify-end gap-2">
      <span className="eyebrow mr-1">Export report</span>
      <button
        className="btn-ghost px-3 py-1.5 text-xs"
        onClick={() =>
          downloadText(
            reportFilename(scan, "md"),
            buildMarkdown(scan, findings),
            "text/markdown;charset=utf-8",
          )
        }
      >
        ↓ Markdown
      </button>
      <button
        className="btn-ghost px-3 py-1.5 text-xs"
        title="Opens the print dialog — choose “Save as PDF”"
        onClick={() => printReport(scan, findings)}
      >
        ↓ PDF
      </button>
    </div>
  );
}
