"use client";
import * as React from "react";
import { Suspense } from "react";
import { useSearchParams } from "next/navigation";
import { toast } from "sonner";
import { AlertTriangle, CheckCircle2, Mail, Plus, Send, XCircle } from "lucide-react";
import { api, qs } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import { canEdit, useMe } from "@/lib/auth";
import { fmtDate, label } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Input, Textarea } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Badge } from "@/components/ui/badge";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { DataTable } from "@/components/data-table";
import { ErrorBox, Field, PageHeader, StatusBadge } from "@/components/common";

function Outreach() {
  const me = useMe();
  const sp = useSearchParams();
  const [status, setStatus] = React.useState("");
  const [page, setPage] = React.useState(1);
  const prospectFilter = sp.get("prospect") || "";
  const { data, loading, error, reload } = useApi<any>(`/outreach${qs({ status, prospect_id: prospectFilter, page, page_size: 25 })}`);
  const { data: templates } = useApi<any[]>("/outreach/templates");
  const { data: prospects } = useApi<any>("/prospects?page_size=200");
  const { data: sys } = useApi<any>("/settings/system");
  const [creating, setCreating] = React.useState(!!prospectFilter);
  const [draft, setDraft] = React.useState<any>({ prospect_id: prospectFilter, template_type: "initial_disclosure", sender_name: me?.full_name || "", sender_company: "", sender_email: "", recipient: "", recipient_name: "" });
  const [sel, setSel] = React.useState<any>(null);
  const [edit, setEdit] = React.useState<any>(null);
  const [confirmed, setConfirmed] = React.useState(false);
  const [err, setErr] = React.useState<string>();

  async function createDraft() {
    setErr(undefined);
    try {
      const body = { ...draft, recipient: draft.recipient || null, sender_email: draft.sender_email || null, sender_company: draft.sender_company || null, recipient_name: draft.recipient_name || null };
      const o = await api("/outreach/drafts", { body });
      setCreating(false);
      reload();
      openMsg(o);
    } catch (e: any) { setErr(e.message); }
  }
  function openMsg(o: any) { setSel(o); setEdit({ subject: o.subject, body: o.body, recipient: o.recipient || "" }); setConfirmed(false); setErr(undefined); }
  async function call(path: string, body?: any, ok?: string) {
    setErr(undefined);
    try {
      const o = await api(path, { body: body ?? {} });
      openMsg(o);
      if (ok) toast.success(ok);
      reload();
    } catch (e: any) { setErr(e.message); }
  }
  async function saveEdit() {
    try {
      const o = await api(`/outreach/${sel.id}`, { method: "PATCH", body: { ...edit, recipient: edit.recipient || null } });
      openMsg(o);
      toast.success("Draft saved");
      reload();
    } catch (e: any) { setErr(e.message); }
  }
  const editable = sel && ["draft", "rejected"].includes(sel.status) && canEdit(me);

  return (
    <div className="mx-auto max-w-7xl">
      <PageHeader title="Responsible Disclosure & Outreach" icon={Mail}
        description="Every message is a draft until a person approves it. Disclosures contain no pricing, threats or deadlines, and are checked for coercive wording before approval. Service proposals are separate and only available after the organization responds. Messages are sent one at a time; there is no bulk sending."
        actions={canEdit(me) && <Button onClick={() => { setCreating(true); setErr(undefined); }}><Plus /> New draft</Button>} />
      <DataTable rows={data?.items} loading={loading} error={error} total={data?.total} page={page} pageSize={25} onPage={setPage} onRowClick={openMsg}
        emptyTitle="No outreach yet"
        toolbar={<Select value={status} onChange={(v) => { setStatus(v); setPage(1); }} placeholder="All statuses" options={[{ value: "", label: "All statuses" }, ...["draft", "pending_approval", "approved", "rejected", "sent"].map((s) => ({ value: s, label: label(s) }))]} />}
        columns={[
          { key: "subj", header: "Message", cell: (r: any) => <div><div className="font-medium">{r.subject}</div><div className="text-xs text-muted-foreground">{r.company_name} · {r.recipient || "no recipient"}</div></div> },
          { key: "type", header: "Template", cell: (r: any) => <Badge variant={["assessment_proposal", "remediation_proposal"].includes(r.template_type) ? "warning" : "secondary"}>{r.template_label}</Badge> },
          { key: "status", header: "Status", cell: (r: any) => <StatusBadge s={r.status} /> },
          { key: "by", header: "Created / approved", cell: (r: any) => <span className="text-xs text-muted-foreground">{r.created_by}{r.approved_by ? ` → ${r.approved_by}` : ""}</span> },
          { key: "date", header: "Updated", cell: (r: any) => <span className="text-xs text-muted-foreground">{fmtDate(r.sent_at || r.approved_at || r.created_at, true)}</span> },
        ]} />

      <Dialog open={creating} onOpenChange={setCreating}>
        <DialogContent>
          <DialogHeader><DialogTitle>New outreach draft</DialogTitle><DialogDescription>The draft is generated from the prospect's current findings with redacted evidence. Review and edit it before submitting for approval.</DialogDescription></DialogHeader>
          <ErrorBox error={err} />
          <Field label="Prospect"><Select value={draft.prospect_id} onChange={(v) => setDraft({ ...draft, prospect_id: v })} placeholder="Select prospect"
            options={(prospects?.items || []).map((p: any) => ({ value: p.id, label: `${p.company_name} (${label(p.stage)})` }))} /></Field>
          <Field label="Template"><Select value={draft.template_type} onChange={(v) => setDraft({ ...draft, template_type: v })}
            options={(templates || []).map((t: any) => ({ value: t.type, label: t.label + (t.paid_service ? " (after response only)" : "") }))} /></Field>
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Your name"><Input value={draft.sender_name} onChange={(e) => setDraft({ ...draft, sender_name: e.target.value })} /></Field>
            <Field label="Your company"><Input value={draft.sender_company} onChange={(e) => setDraft({ ...draft, sender_company: e.target.value })} /></Field>
            <Field label="Your email"><Input type="email" value={draft.sender_email} onChange={(e) => setDraft({ ...draft, sender_email: e.target.value })} /></Field>
            <Field label="Recipient (security contact)" hint="Defaults to the prospect's contact"><Input type="email" value={draft.recipient} onChange={(e) => setDraft({ ...draft, recipient: e.target.value })} /></Field>
          </div>
          <DialogFooter><Button variant="ghost" onClick={() => setCreating(false)}>Cancel</Button>
            <Button disabled={!draft.prospect_id || !draft.sender_name} onClick={createDraft}>Generate draft</Button></DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!sel} onOpenChange={(o) => !o && setSel(null)}>
        <DialogContent wide>
          {sel && edit && (<>
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">{sel.template_label} <StatusBadge s={sel.status} /></DialogTitle>
              <DialogDescription>{sel.company_name} · created by {sel.created_by}{sel.approved_by ? ` · approved by ${sel.approved_by} ${fmtDate(sel.approved_at, true)}` : ""}{sel.sent_at ? ` · sent ${fmtDate(sel.sent_at, true)} (${sel.sent_via})` : ""}</DialogDescription>
            </DialogHeader>
            <ErrorBox error={err} />
            {sel.violations?.length > 0 && (
              <div className="flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 p-3 text-xs text-amber-200">
                <AlertTriangle className="mt-0.5 size-4 shrink-0" /> Remove before approval: {sel.violations.join(", ")}. A disclosure must not mention payment, deadlines, publication threats or claims of access.
              </div>
            )}
            {sel.rejection_reason && <div className="text-xs text-rose-300">Rejected: {sel.rejection_reason}</div>}
            <Field label="Recipient"><Input type="email" disabled={!editable} value={edit.recipient} onChange={(e) => setEdit({ ...edit, recipient: e.target.value })} /></Field>
            <Field label="Subject"><Input disabled={!editable} value={edit.subject} onChange={(e) => setEdit({ ...edit, subject: e.target.value })} /></Field>
            <Field label="Message"><Textarea disabled={!editable} rows={16} className="font-mono text-xs" value={edit.body} onChange={(e) => setEdit({ ...edit, body: e.target.value })} /></Field>
            {sel.status === "pending_approval" && canEdit(me) && (
              <label className="flex items-start gap-2 text-sm"><input type="checkbox" className="mt-1" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />
                I reviewed this message, manually verified the findings it mentions, and confirm it describes only publicly observable issues without claiming access or requesting payment.</label>
            )}
            <DialogFooter className="flex-wrap">
              {editable && <><Button variant="outline" onClick={saveEdit}>Save draft</Button>
                <Button onClick={async () => { await saveEdit(); await call(`/outreach/${sel.id}/submit`, {}, "Submitted for approval"); }}>Submit for approval</Button></>}
              {sel.status === "pending_approval" && canEdit(me) && <>
                <Button variant="outline" onClick={() => { const reason = prompt("Reason for rejection?") || ""; call(`/outreach/${sel.id}/decision`, { approve: false, reason }, "Rejected"); }}><XCircle /> Reject</Button>
                <Button disabled={!confirmed} onClick={() => call(`/outreach/${sel.id}/decision`, { approve: true, confirm_reviewed: true }, "Approved")}><CheckCircle2 /> Approve</Button>
              </>}
              {sel.status === "approved" && canEdit(me) && <>
                <Button variant="outline" onClick={() => call(`/outreach/${sel.id}/send`, { via: "manual" }, "Marked as sent")}>I sent it myself</Button>
                <Button disabled={!sys?.smtp_configured} title={sys?.smtp_configured ? "" : "SMTP is not configured"} onClick={() => call(`/outreach/${sel.id}/send`, { via: "smtp" }, "Sent")}><Send /> Send via SMTP</Button>
              </>}
            </DialogFooter>
          </>)}
        </DialogContent>
      </Dialog>
    </div>
  );
}
export default function Page() { return <Suspense><Outreach /></Suspense>; }
