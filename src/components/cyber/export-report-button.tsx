import { FileDown, Presentation } from "lucide-react";

/*
 * Export actions for the Cybersecurity page header, on both profiles. Two
 * profile-aware downloads built from the active scope (this client, or the estate
 * roll-up): the PDF report and the PPTX deck, both from the same report model.
 * Plain anchors so the browser sends the session cookie and saves the attachment.
 */
const linkStyle = {
  background: "transparent",
  color: "var(--k-blue)",
  border: "1px solid var(--k-line)",
  fontSize: 12,
  fontWeight: 500,
  textDecoration: "none",
} as const;

export function ExportReportButton() {
  return (
    <>
      <a href="/cybersecurity/report/pdf" className="flex items-center gap-1.5 px-3 py-1.5 font-mono" style={linkStyle}>
        <FileDown size={13} /> Export PDF
      </a>
      <a href="/cybersecurity/report/pptx" className="flex items-center gap-1.5 px-3 py-1.5 font-mono" style={linkStyle}>
        <Presentation size={13} /> Export deck
      </a>
    </>
  );
}
