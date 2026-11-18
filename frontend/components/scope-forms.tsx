"use client";
import * as React from "react";
import { toast } from "sonner";
import { Loader2, Plus } from "lucide-react";
import { api } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import { Button } from "@/components/ui/button";
import { Input, Textarea } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { ErrorBox, Field } from "@/components/common";

export const METHODS = [
  { value: "passive_http", label: "Passive HTTP", hint: "GET public pages, scripts, robots, sitemap, security.txt (required)" },
  { value: "dns_lookup", label: "DNS lookup", hint: "Public DNS records" },
  { value: "tls_inspection", label: "TLS inspection", hint: "Certificate and protocol handshakes" },
  { value: "monitoring", label: "Scheduled monitoring", hint: "Allow repeat scans on a schedule" },
  { value: "browser_inspection", label: "Browser inspection", hint: "Headless browser render; needs written owner authorization" },
];
export const BASES = [
  { value: "owner_written_authorization", label: "Written authorization from the owner" },
  { value: "vdp_or_bug_bounty", label: "Published VDP / bug bounty program covering this domain" },
  { value: "own_asset", label: "Our own asset" },
];

export function OrgPicker({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const { data, reload } = useApi<any>("/organizations?page_size=200");
  const [creating, setCreating] = React.useState(false);
  const [name, setName] = React.useState("");
  async function create() {
    if (!name.trim()) return;
    try {
      const o = await api("/organizations", { body: { name: name.trim() } });
      await reload();
      onChange(o.id);
      setCreating(false);
      setName("");
    } catch (e: any) {
      toast.error(e.message);
    }
  }
  if (creating)
    return (
      <div className="flex gap-2">
        <Input autoFocus value={name} onChange={(e) => setName(e.target.value)} placeholder="Organization name" onKeyDown={(e) => e.key === "Enter" && (e.preventDefault(), create())} />
        <Button type="button" onClick={create}>Create</Button>
        <Button type="button" variant="ghost" onClick={() => setCreating(false)}>Cancel</Button>
      </div>
    );
  return (
    <div className="flex gap-2">
      <Select value={value} onChange={onChange} placeholder="Select organization" className="flex-1"
        options={(data?.items || []).map((o: any) => ({ value: o.id, label: o.name }))} />
      <Button type="button" variant="outline" onClick={() => setCreating(true)}><Plus /> New</Button>
    </div>
  );
}

export type AuthFields = {
  authorization_status: string; authorization_basis: string; authorized_by: string; authorization_reference: string;
  authorization_date: string; expiration_date: string; permitted_methods: string[]; include_subdomains?: boolean;
  max_requests_per_minute?: number; verification_notes?: string;
};

export function emptyAuth(): AuthFields {
  const today = new Date().toISOString().slice(0, 10);
  const exp = new Date(Date.now() + 90 * 864e5).toISOString().slice(0, 10);
  return { authorization_status: "pending", authorization_basis: "owner_written_authorization", authorized_by: "", authorization_reference: "",
    authorization_date: today, expiration_date: exp, permitted_methods: ["passive_http"], include_subdomains: false, max_requests_per_minute: 30, verification_notes: "" };
}

export function AuthorizationFields({ v, set, showRate = true }: { v: AuthFields; set: (p: Partial<AuthFields>) => void; showRate?: boolean }) {
  const toggle = (m: string) => {
    if (m === "passive_http") return;
    set({ permitted_methods: v.permitted_methods.includes(m) ? v.permitted_methods.filter((x) => x !== m) : [...v.permitted_methods, m] });
  };
  return (
    <div className="grid gap-3 sm:grid-cols-2">
      <Field label="Authorization basis">
        <Select value={v.authorization_basis} onChange={(x) => set({ authorization_basis: x })} options={BASES} />
      </Field>
      <Field label="Status" hint="Only 'authorized' domains can be scanned">
        <Select value={v.authorization_status} onChange={(x) => set({ authorization_status: x })}
          options={[{ value: "pending", label: "Pending" }, { value: "authorized", label: "Authorized" }, { value: "revoked", label: "Revoked" }, { value: "expired", label: "Expired" }]} />
      </Field>
      <Field label="Authorized by" hint="Name and role of the person who granted permission">
        <Input value={v.authorized_by} onChange={(e) => set({ authorized_by: e.target.value })} placeholder="e.g. Jane Smith, CISO" />
      </Field>
      <Field label="Authorization reference" hint="Contract ID, program URL or ticket number">
        <Input value={v.authorization_reference} onChange={(e) => set({ authorization_reference: e.target.value })} placeholder="e.g. SOW-2026-014 or https://…/security" />
      </Field>
      <Field label="Authorization date"><Input type="date" value={v.authorization_date} onChange={(e) => set({ authorization_date: e.target.value })} /></Field>
      <Field label="Expiration date"><Input type="date" value={v.expiration_date} onChange={(e) => set({ expiration_date: e.target.value })} /></Field>
      <div className="sm:col-span-2">
        <div className="mb-1.5 text-xs font-medium text-muted-foreground">Permitted testing methods</div>
        <div className="grid gap-1.5 sm:grid-cols-2">
          {METHODS.map((m) => {
            const disabled = m.value === "browser_inspection" && v.authorization_basis === "vdp_or_bug_bounty";
            return (
              <label key={m.value} className="flex items-start gap-2 rounded-md border p-2 text-sm" title={m.hint}>
                <input type="checkbox" className="mt-0.5" checked={v.permitted_methods.includes(m.value)} disabled={m.value === "passive_http" || disabled}
                  onChange={() => toggle(m.value)} />
                <span><span className="font-medium">{m.label}</span><br /><span className="text-[11px] text-muted-foreground">{disabled ? "Not allowed under a VDP basis" : m.hint}</span></span>
              </label>
            );
          })}
        </div>
      </div>
      {showRate && (
        <>
          <Field label="Max requests per minute" hint="Per-domain pacing (1–120)">
            <Input type="number" min={1} max={120} value={v.max_requests_per_minute} onChange={(e) => set({ max_requests_per_minute: Number(e.target.value) })} />
          </Field>
          <label className="mt-6 flex items-center gap-2 text-sm">
            <input type="checkbox" checked={!!v.include_subdomains} onChange={(e) => set({ include_subdomains: e.target.checked })} /> Include subdomains in scope
          </label>
          <div className="sm:col-span-2">
            <Field label="Verification notes"><Textarea value={v.verification_notes} onChange={(e) => set({ verification_notes: e.target.value })} placeholder="How authorization was verified, contacts, restrictions…" /></Field>
          </div>
        </>
      )}
    </div>
  );
}

export function AddDomainsDialog({ open, onOpenChange, onDone }: { open: boolean; onOpenChange: (o: boolean) => void; onDone: () => void }) {
  const [mode, setMode] = React.useState<"single" | "multiple" | "csv">("single");
  const [org, setOrg] = React.useState("");
  const [domain, setDomain] = React.useState("");
  const [list, setList] = React.useState("");
  const [file, setFile] = React.useState<File | null>(null);
  const [auth, setAuth] = React.useState<AuthFields>(emptyAuth());
  const [error, setError] = React.useState<string>();
  const [busy, setBusy] = React.useState(false);
  const [result, setResult] = React.useState<any>();
  const set = (p: Partial<AuthFields>) => setAuth((a) => ({ ...a, ...p }));
  React.useEffect(() => { if (open) { setError(undefined); setResult(undefined); } }, [open]);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      const common = { ...auth, authorization_date: auth.authorization_date || null, expiration_date: auth.expiration_date || null,
        authorized_by: auth.authorized_by || null, authorization_reference: auth.authorization_reference || null };
      if (mode === "csv") {
        if (!file) throw new Error("Choose a CSV file");
        const fd = new FormData();
        fd.append("file", file);
        const r = await api("/domains/import-csv", { form: fd });
        setResult(r);
        toast.success(`Imported ${r.added.length} domain(s)`);
      } else {
        if (!org) throw new Error("Select or create an organization");
        if (mode === "single") {
          await api("/domains", { body: { ...common, organization_id: org, domain, verification_notes: auth.verification_notes || null } });
          toast.success(`${domain} added to scope`);
          onOpenChange(false);
        } else {
          const domains = list.split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean);
          const r = await api("/domains/bulk", { body: { organization_id: org, domains, authorization_basis: auth.authorization_basis,
            authorization_reference: common.authorization_reference, authorized_by: common.authorized_by, authorization_date: common.authorization_date,
            expiration_date: common.expiration_date, permitted_methods: auth.permitted_methods,
            authorization_status: auth.authorization_status === "authorized" ? "authorized" : "pending" } });
          setResult(r);
          toast.success(`Added ${r.added.length} domain(s)`);
        }
      }
      onDone();
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent wide>
        <DialogHeader>
          <DialogTitle>Add domains to an authorized scope</DialogTitle>
          <DialogDescription>Only domains recorded here can be scanned, and only after they are marked authorized with a valid date range and reference.</DialogDescription>
        </DialogHeader>
        <div className="flex gap-1 rounded-lg bg-muted p-1 text-xs">
          {(["single", "multiple", "csv"] as const).map((m) => (
            <button key={m} type="button" onClick={() => setMode(m)} className={`flex-1 rounded-md px-3 py-1.5 ${mode === m ? "bg-card text-foreground shadow" : "text-muted-foreground"}`}>
              {m === "single" ? "Single URL" : m === "multiple" ? "Multiple URLs" : "CSV / asset inventory"}
            </button>
          ))}
        </div>
        <form onSubmit={submit} className="flex flex-col gap-4">
          <ErrorBox error={error} />
          {mode !== "csv" && <Field label="Organization"><OrgPicker value={org} onChange={setOrg} /></Field>}
          {mode === "single" && <Field label="Website URL or domain"><Input value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="https://www.example.com" required /></Field>}
          {mode === "multiple" && <Field label="URLs or domains" hint="One per line, or separated by commas"><Textarea rows={5} value={list} onChange={(e) => setList(e.target.value)} placeholder={"example.com\nshop.example.com"} required /></Field>}
          {mode === "csv" ? (
            <div className="flex flex-col gap-2">
              <Field label="CSV file" hint="Columns: organization, domain, authorization_basis, authorized_by, authorization_reference, authorization_date, expiration_date, permitted_methods (semicolon-separated), status, include_subdomains">
                <Input type="file" accept=".csv,text/csv" onChange={(e) => setFile(e.target.files?.[0] || null)} />
              </Field>
            </div>
          ) : (
            <AuthorizationFields v={auth} set={set} showRate={mode === "single"} />
          )}
          {result && (
            <div className="rounded-md border p-3 text-xs">
              <div>Added: {result.added.join(", ") || "none"}</div>
              {result.skipped.length > 0 && <div className="mt-1 text-amber-300">Skipped: {result.skipped.map((s: any) => `${s.input || "line " + s.line} (${s.reason})`).join("; ")}</div>}
            </div>
          )}
          <DialogFooter>
            <Button type="button" variant="ghost" onClick={() => onOpenChange(false)}>Close</Button>
            <Button type="submit" disabled={busy}>{busy && <Loader2 className="animate-spin" />} Add to scope</Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export function RunAssessmentDialog({ domains, open, onOpenChange, onStarted }: {
  domains: any[]; open: boolean; onOpenChange: (o: boolean) => void; onStarted: (a: any) => void;
}) {
  const allowed = METHODS.filter((m) => m.value !== "monitoring" && domains.every((d) => d.permitted_methods?.includes(m.value)));
  const [methods, setMethods] = React.useState<string[]>(["passive_http"]);
  const [name, setName] = React.useState("");
  const [error, setError] = React.useState<string>();
  const [busy, setBusy] = React.useState(false);
  React.useEffect(() => { if (open) { setMethods(allowed.map((m) => m.value).filter((m) => m !== "browser_inspection")); setError(undefined); } }, [open]); // eslint-disable-line
  async function start() {
    setBusy(true);
    setError(undefined);
    try {
      const a = await api("/assessments", { body: { domain_ids: domains.map((d) => d.id), methods, name: name || undefined } });
      toast.success("Assessment queued");
      onStarted(a);
      onOpenChange(false);
    } catch (e: any) {
      setError(e.message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Run passive assessment</DialogTitle>
          <DialogDescription>{domains.map((d) => d.domain).join(", ")}</DialogDescription>
        </DialogHeader>
        <ErrorBox error={error} />
        <Field label="Name (optional)"><Input value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. Q4 baseline" /></Field>
        <div className="flex flex-col gap-1.5">
          <div className="text-xs font-medium text-muted-foreground">Methods (limited to what every selected domain permits)</div>
          {allowed.map((m) => (
            <label key={m.value} className="flex items-center gap-2 text-sm">
              <input type="checkbox" disabled={m.value === "passive_http"} checked={methods.includes(m.value)}
                onChange={() => setMethods((x) => (x.includes(m.value) ? x.filter((y) => y !== m.value) : [...x, m.value]))} />
              {m.label} <span className="text-xs text-muted-foreground">— {m.hint}</span>
            </label>
          ))}
        </div>
        <p className="text-xs text-muted-foreground">The scanner only sends GET/HEAD requests to in-scope hosts, follows no out-of-scope redirects, never contacts private or metadata addresses, and never uses discovered credentials.</p>
        <DialogFooter>
          <Button variant="ghost" onClick={() => onOpenChange(false)}>Cancel</Button>
          <Button onClick={start} disabled={busy}>{busy && <Loader2 className="animate-spin" />} Start assessment</Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
