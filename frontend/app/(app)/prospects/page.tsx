"use client";
import * as React from "react";
import { Suspense } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { toast } from "sonner";
import { BarChart3, Mail } from "lucide-react";
import { api, qs } from "@/lib/api";
import { useApi, useDebounced } from "@/lib/hooks";
import { canEdit, useMe } from "@/lib/auth";
import { fmtDate, label } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Input, Textarea } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Card } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { DataTable } from "@/components/data-table";
import { ConfidenceBadge, ErrorBox, Field, PageHeader, SeverityBadge, StatusBadge } from "@/components/common";

function Prospects() {
  const me = useMe();
  const sp = useSearchParams();
  const router = useRouter();
  const [stage, setStage] = React.useState(sp.get("stage") || "");
  const [q, setQ] = React.useState("");
  const [industry, setIndustry] = React.useState("");
  const [outreach, setOutreach] = React.useState("");
  const [page, setPage] = React.useState(1);
  const dq = useDebounced(q);
  const { data: opts } = useApi<any>("/filters/options");
  const { data: pipe, reload: reloadPipe } = useApi<any[]>("/prospects/pipeline");
  const { data, loading, error, reload } = useApi<any>(`/prospects${qs({ stage, q: dq, industry, outreach_status: outreach, page, page_size: 25 })}`);
  const [sel, setSel] = React.useState<any>(null);
  const [form, setForm] = React.useState<any>({});
  const [err, setErr] = React.useState<string>();

  function open(p: any) {
    setSel(p);
    setErr(undefined);
    setForm({ stage: p.stage, contact_email: p.contact_email || "", security_contact: p.security_contact || "", follow_up_date: p.follow_up_date || "",
      last_contact_date: p.last_contact_date || "", estimated_value: p.estimated_value ?? "", notes: p.notes || "" });
  }
  async function save() {
    try {
      const body: any = { ...form, estimated_value: form.estimated_value === "" ? null : Number(form.estimated_value),
        follow_up_date: form.follow_up_date || null, last_contact_date: form.last_contact_date || null, contact_email: form.contact_email || null };
      if (body.stage === sel.stage) delete body.stage;
      await api(`/prospects/${sel.id}`, { method: "PATCH", body });
      toast.success("Prospect updated");
      setSel(null);
      reload();
      reloadPipe();
    } catch (e: any) { setErr(e.message); }
  }

  return (
    <div className="mx-auto max-w-7xl">
      <PageHeader title="Prospect Management" icon={BarChart3}
        description="Organizations with findings, tracked through responsible disclosure. Automated findings are never presented as confirmed breaches, and no one is contacted without human approval in Outreach." />
      <div className="mb-4 grid grid-cols-2 gap-2 sm:grid-cols-5 lg:grid-cols-10">
        {(pipe || []).map((s: any, i: number) => (
          <button key={s.stage} onClick={() => { setStage(stage === s.stage ? "" : s.stage); setPage(1); }}
            className={`rounded-lg border p-2.5 text-left transition hover:border-primary/50 ${stage === s.stage ? "border-primary bg-primary/10" : "bg-card"}`}>
            <div className="text-[10px] text-muted-foreground">{i + 1}. {label(s.stage)}</div>
            <div className="mt-1 text-lg font-semibold tabular-nums">{s.count}</div>
          </button>
        ))}
      </div>
      <DataTable rows={data?.items} loading={loading} error={error} total={data?.total} page={page} pageSize={25} onPage={setPage} onRowClick={canEdit(me) ? open : undefined}
        emptyTitle="No prospects" emptyHint="Prospects are created when an assessment completes."
        toolbar={<>
          <Input value={q} onChange={(e) => { setQ(e.target.value); setPage(1); }} placeholder="Search company or email…" className="max-w-xs" />
          <Select value={industry} onChange={(v) => { setIndustry(v); setPage(1); }} placeholder="Industry" options={[{ value: "", label: "All industries" }, ...(opts?.industries || []).map((x: string) => ({ value: x, label: x }))]} />
          <Select value={outreach} onChange={(v) => { setOutreach(v); setPage(1); }} placeholder="Outreach status" options={[{ value: "", label: "Any outreach status" }, ...(opts?.outreach_statuses || []).map((x: string) => ({ value: x, label: label(x) }))]} />
        </>}
        columns={[
          { key: "name", header: "Company", cell: (r: any) => <div><div className="font-medium">{r.company_name}</div><div className="text-xs text-muted-foreground">{r.domains.join(", ")}{r.industry ? ` · ${r.industry}` : ""}</div></div> },
          { key: "stage", header: "Stage", cell: (r: any) => <StatusBadge s={r.stage} /> },
          { key: "findings", header: "Findings", sortValue: (r: any) => r.finding_count, cell: (r: any) => <span className="text-xs">{r.finding_count} ({r.reviewed_findings} reviewed)</span> },
          { key: "sev", header: "Highest", cell: (r: any) => <SeverityBadge s={r.highest_severity} /> },
          { key: "conf", header: "Confidence", cell: (r: any) => <ConfidenceBadge c={r.overall_confidence} labelText={r.overall_confidence_label} /> },
          { key: "contact", header: "Security contact", cell: (r: any) => <span className="block max-w-48 truncate text-xs">{r.security_contact || r.contact_email || "—"}</span> },
          { key: "report", header: "Report", cell: (r: any) => <span className="text-xs">{label(r.report_status)}</span> },
          { key: "outreach", header: "Outreach", cell: (r: any) => <span className="text-xs">{label(r.outreach_status)}</span> },
          { key: "follow", header: "Follow-up", sortValue: (r: any) => r.follow_up_date || "", cell: (r: any) => <span className="text-xs">{fmtDate(r.follow_up_date)}</span> },
          { key: "value", header: "Est. value", sortValue: (r: any) => r.estimated_value || 0, cell: (r: any) => <span className="text-xs tabular-nums">{r.estimated_value != null ? r.estimated_value.toLocaleString() : "—"}</span> },
        ]} />
      <Dialog open={!!sel} onOpenChange={(o) => !o && setSel(null)}>
        <DialogContent wide>
          {sel && (<>
            <DialogHeader><DialogTitle>{sel.company_name}</DialogTitle>
              <DialogDescription>Moving past manual review requires at least one finding reviewed. "Disclosure sent" is set automatically when an approved disclosure is sent.</DialogDescription></DialogHeader>
            <ErrorBox error={err} />
            <div className="grid gap-3 sm:grid-cols-2">
              <Field label="Pipeline stage"><Select value={form.stage} onChange={(v) => setForm({ ...form, stage: v })} options={(opts?.pipeline_stages || []).map((s: string, i: number) => ({ value: s, label: `${i + 1}. ${label(s)}` }))} /></Field>
              <Field label="Estimated service value"><Input type="number" min={0} value={form.estimated_value} onChange={(e) => setForm({ ...form, estimated_value: e.target.value })} /></Field>
              <Field label="Contact email"><Input value={form.contact_email} onChange={(e) => setForm({ ...form, contact_email: e.target.value })} /></Field>
              <Field label="Security contact"><Input value={form.security_contact} onChange={(e) => setForm({ ...form, security_contact: e.target.value })} /></Field>
              <Field label="Last contact"><Input type="date" value={form.last_contact_date} onChange={(e) => setForm({ ...form, last_contact_date: e.target.value })} /></Field>
              <Field label="Follow-up date"><Input type="date" value={form.follow_up_date} onChange={(e) => setForm({ ...form, follow_up_date: e.target.value })} /></Field>
              <div className="sm:col-span-2"><Field label="Notes"><Textarea rows={4} value={form.notes} onChange={(e) => setForm({ ...form, notes: e.target.value })} /></Field></div>
            </div>
            <DialogFooter className="sm:justify-between">
              <Button variant="outline" onClick={() => router.push(`/outreach?prospect=${sel.id}`)}><Mail /> Outreach</Button>
              <div className="flex gap-2"><Button variant="ghost" onClick={() => setSel(null)}>Cancel</Button><Button onClick={save}>Save</Button></div>
            </DialogFooter>
          </>)}
        </DialogContent>
      </Dialog>
    </div>
  );
}
export default function Page() { return <Suspense><Prospects /></Suspense>; }
