"use client";
import * as React from "react";
import { Suspense } from "react";
import { useSearchParams } from "next/navigation";
import { toast } from "sonner";
import { Download, FileText, Loader2, Plus, RefreshCw, Trash2 } from "lucide-react";
import { api, qs } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import { canEdit, useMe } from "@/lib/auth";
import { fmtDate } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { DataTable } from "@/components/data-table";
import { ErrorBox, Field, PageHeader, SeverityBadge, StatusBadge } from "@/components/common";

function Reports() {
  const me = useMe();
  const sp = useSearchParams();
  const [page, setPage] = React.useState(1);
  const { data, loading, error, reload } = useApi<any>(`/reports${qs({ page, page_size: 25 })}`);
  const { data: orgs } = useApi<any>("/organizations?page_size=200");
  const [open, setOpen] = React.useState(sp.get("new") === "1");
  const [org, setOrg] = React.useState(sp.get("org") || "");
  const [assessment, setAssessment] = React.useState(sp.get("assessment") || "");
  const { data: assessments } = useApi<any>(org ? `/assessments?organization_id=${org}&status=completed&page_size=50` : null);
  const [title, setTitle] = React.useState("");
  const [researcher, setResearcher] = React.useState("");
  const [info, setInfo] = React.useState(true);
  const [formats, setFormats] = React.useState(["pdf", "html", "json", "csv"]);
  const [err, setErr] = React.useState<string>();
  const [busy, setBusy] = React.useState(false);

  async function create() {
    setBusy(true);
    setErr(undefined);
    try {
      const orgName = orgs?.items.find((o: any) => o.id === org)?.name || "Organization";
      await api("/reports", { body: { organization_id: org, assessment_id: assessment || null, title: title || `Security exposure report – ${orgName}`,
        formats, include_informational: info, researcher_name: researcher || null } });
      toast.success("Report generated");
      setOpen(false);
      reload();
    } catch (e: any) { setErr(e.message); } finally { setBusy(false); }
  }
  async function act(r: any, what: string) {
    try {
      if (what === "final") await api(`/reports/${r.id}`, { method: "PATCH", body: { status: r.status === "final" ? "draft" : "final" } });
      if (what === "regen") await api(`/reports/${r.id}/regenerate`, { method: "POST" });
      if (what === "delete") { if (!confirm("Delete this report and its files?")) return; await api(`/reports/${r.id}`, { method: "DELETE" }); }
      reload();
    } catch (e: any) { toast.error(e.message); }
  }

  return (
    <div className="mx-auto max-w-7xl">
      <PageHeader title="Report Generator" icon={FileText}
        description="Professional reports with scope, methodology, redacted evidence, risk, remediation, limitations and authorization details. Every report states that automated observations require human verification."
        actions={canEdit(me) && <Button onClick={() => setOpen(true)}><Plus /> New report</Button>} />
      <DataTable rows={data?.items} loading={loading} error={error} total={data?.total} page={page} pageSize={25} onPage={setPage}
        emptyTitle="No reports yet" emptyHint="Generate one after an assessment completes."
        columns={[
          { key: "title", header: "Report", cell: (r: any) => <div><div className="font-medium">{r.title}</div><div className="text-xs text-muted-foreground">{r.organization_name}</div></div> },
          { key: "status", header: "Status", cell: (r: any) => <StatusBadge s={r.status} /> },
          { key: "findings", header: "Findings", cell: (r: any) => <span className="text-xs">{r.finding_count}</span> },
          { key: "sev", header: "Highest", cell: (r: any) => <SeverityBadge s={r.highest_severity} /> },
          { key: "date", header: "Generated", cell: (r: any) => <span className="text-xs text-muted-foreground">{fmtDate(r.updated_at, true)}</span> },
          { key: "files", header: "Download", cell: (r: any) => <div className="flex flex-wrap gap-1">{r.formats.map((f: string) => (
            <Button key={f} asChild size="sm" variant="outline"><a href={`/api/reports/${r.id}/download/${f}`}><Download /> {f.toUpperCase()}</a></Button>))}</div> },
          { key: "act", header: "", cell: (r: any) => canEdit(me) && <div className="flex gap-1">
            <Button size="sm" variant="ghost" onClick={() => act(r, "final")}>{r.status === "final" ? "Reopen" : "Finalize"}</Button>
            <Button size="icon" variant="ghost" aria-label="Regenerate" onClick={() => act(r, "regen")}><RefreshCw /></Button>
            <Button size="icon" variant="ghost" aria-label="Delete" onClick={() => act(r, "delete")}><Trash2 /></Button></div> },
        ]} />
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent>
          <DialogHeader><DialogTitle>Generate report</DialogTitle>
            <DialogDescription>Includes all open, in-review and confirmed findings for the organization. False positives and remediated items are excluded.</DialogDescription></DialogHeader>
          <ErrorBox error={err} />
          <Field label="Organization"><Select value={org} onChange={(v) => { setOrg(v); setAssessment(""); }} placeholder="Select organization" options={(orgs?.items || []).map((o: any) => ({ value: o.id, label: o.name }))} /></Field>
          <Field label="Assessment (optional)"><Select value={assessment} onChange={setAssessment} placeholder="Latest observations"
            options={[{ value: "", label: "All recorded observations" }, ...(assessments?.items || []).map((a: any) => ({ value: a.id, label: `${a.name} (${fmtDate(a.completed_at)})` }))]} /></Field>
          <Field label="Title"><Input value={title} onChange={(e) => setTitle(e.target.value)} placeholder="Security exposure report – …" /></Field>
          <Field label="Prepared by (shown on the report)"><Input value={researcher} onChange={(e) => setResearcher(e.target.value)} placeholder="Your name / company" /></Field>
          <div className="flex flex-wrap gap-3 text-sm">
            {["pdf", "html", "json", "csv"].map((f) => <label key={f} className="flex items-center gap-1.5"><input type="checkbox" checked={formats.includes(f)} onChange={() => setFormats((x) => x.includes(f) ? x.filter((y) => y !== f) : [...x, f])} />{f.toUpperCase()}</label>)}
            <label className="flex items-center gap-1.5"><input type="checkbox" checked={info} onChange={(e) => setInfo(e.target.checked)} /> Include informational</label>
          </div>
          <DialogFooter><Button variant="ghost" onClick={() => setOpen(false)}>Cancel</Button>
            <Button disabled={!org || !formats.length || busy} onClick={create}>{busy && <Loader2 className="animate-spin" />} Generate</Button></DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
export default function Page() { return <Suspense><Reports /></Suspense>; }
