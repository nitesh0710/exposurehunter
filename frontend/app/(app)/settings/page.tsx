"use client";
import * as React from "react";
import { toast } from "sonner";
import { Plus, Settings } from "lucide-react";
import { api } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import { isAdmin, useMe } from "@/lib/auth";
import { fmtDate, label } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Input, Textarea } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { DataTable } from "@/components/data-table";
import { Code, ErrorBox, Field, KV, PageHeader, SeverityBadge } from "@/components/common";

function Account() {
  const me = useMe();
  const [cur, setCur] = React.useState("");
  const [nw, setNw] = React.useState("");
  const [err, setErr] = React.useState<string>();
  async function change(e: React.FormEvent) {
    e.preventDefault();
    setErr(undefined);
    try { await api("/auth/change-password", { body: { current_password: cur, new_password: nw } }); toast.success("Password changed; other sessions were signed out"); setCur(""); setNw(""); }
    catch (e: any) { setErr(e.message); }
  }
  return (
    <Card className="max-w-xl">
      <CardHeader><CardTitle>Account</CardTitle><CardDescription>{me?.email} · {me?.role}</CardDescription></CardHeader>
      <CardContent>
        <form onSubmit={change} className="flex flex-col gap-3">
          <ErrorBox error={err} />
          <Field label="Current password"><Input type="password" autoComplete="current-password" value={cur} onChange={(e) => setCur(e.target.value)} required /></Field>
          <Field label="New password" hint="12+ characters, mixing at least three of: lowercase, uppercase, digits, symbols"><Input type="password" autoComplete="new-password" value={nw} onChange={(e) => setNw(e.target.value)} required minLength={12} /></Field>
          <Button type="submit" className="self-start">Change password</Button>
        </form>
      </CardContent>
    </Card>
  );
}

function Users() {
  const { data, loading, error, reload } = useApi<any[]>("/users");
  const [open, setOpen] = React.useState(false);
  const [f, setF] = React.useState({ email: "", full_name: "", password: "", role: "analyst" });
  const [err, setErr] = React.useState<string>();
  async function create() {
    setErr(undefined);
    try { await api("/users", { body: f }); toast.success("User created"); setOpen(false); setF({ email: "", full_name: "", password: "", role: "analyst" }); reload(); }
    catch (e: any) { setErr(e.message); }
  }
  async function patch(u: any, body: any) {
    try { await api(`/users/${u.id}`, { method: "PATCH", body }); reload(); toast.success("Saved"); } catch (e: any) { toast.error(e.message); }
  }
  return (<>
    <div className="mb-3 flex justify-end"><Button onClick={() => setOpen(true)}><Plus /> Add user</Button></div>
    <DataTable rows={data} loading={loading} error={error}
      columns={[
        { key: "email", header: "User", cell: (u: any) => <div><div className="font-medium">{u.full_name || u.email}</div><div className="text-xs text-muted-foreground">{u.email}</div></div> },
        { key: "role", header: "Role", cell: (u: any) => <Select value={u.role} onChange={(v) => patch(u, { role: v })} className="min-w-28" options={["admin", "analyst", "viewer"].map((r) => ({ value: r, label: r }))} /> },
        { key: "active", header: "Active", cell: (u: any) => <Button size="sm" variant="outline" onClick={() => patch(u, { is_active: !u.is_active })}>{u.is_active ? "Deactivate" : "Activate"}</Button> },
        { key: "login", header: "Last login", cell: (u: any) => <span className="text-xs text-muted-foreground">{fmtDate(u.last_login_at, true)}</span> },
      ]} />
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogContent>
        <DialogHeader><DialogTitle>Add user</DialogTitle></DialogHeader>
        <ErrorBox error={err} />
        <Field label="Email"><Input value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} /></Field>
        <Field label="Full name"><Input value={f.full_name} onChange={(e) => setF({ ...f, full_name: e.target.value })} /></Field>
        <Field label="Initial password" hint="Share it securely; the user should change it after first login"><Input type="password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} /></Field>
        <Field label="Role" hint="Admin: users, rules, purge. Analyst: scope, scans, triage, reports, outreach. Viewer: read-only."><Select value={f.role} onChange={(v) => setF({ ...f, role: v })} options={["admin", "analyst", "viewer"].map((r) => ({ value: r, label: r }))} /></Field>
        <DialogFooter><Button variant="ghost" onClick={() => setOpen(false)}>Cancel</Button><Button onClick={create}>Create</Button></DialogFooter>
      </DialogContent>
    </Dialog>
  </>);
}

function Rules() {
  const me = useMe();
  const { data, loading, error, reload } = useApi<any[]>("/settings/rules");
  const [open, setOpen] = React.useState(false);
  const [f, setF] = React.useState<any>({ rule_id: "", name: "", category: "api_key", pattern: "", secret_group: 1, min_entropy: 3.5, base_confidence: 0.6, severity: "medium", remediation: "" });
  const [sample, setSample] = React.useState("");
  const [results, setResults] = React.useState<any[] | null>(null);
  const [err, setErr] = React.useState<string>();
  async function toggle(r: any) { try { await api(`/settings/rules/${r.id}`, { method: "PATCH", body: { enabled: !r.enabled } }); reload(); } catch (e: any) { toast.error(e.message); } }
  async function create() { setErr(undefined); try { await api("/settings/rules", { body: { ...f, secret_group: Number(f.secret_group), min_entropy: Number(f.min_entropy), base_confidence: Number(f.base_confidence) } }); toast.success("Rule added"); setOpen(false); reload(); } catch (e: any) { setErr(e.message); } }
  async function test() { try { setResults(await api("/settings/rules/test", { body: { sample } })); } catch (e: any) { toast.error(e.message); } }
  return (<>
    <Card className="mb-4">
      <CardHeader><CardTitle>Test rules</CardTitle><CardDescription>Paste SYNTHETIC sample text. Matches are shown redacted and nothing is stored.</CardDescription></CardHeader>
      <CardContent className="flex flex-col gap-2">
        <Textarea rows={4} className="font-mono text-xs" value={sample} onChange={(e) => setSample(e.target.value)} placeholder={'const apiKey = "…synthetic value…";'} />
        <Button size="sm" className="self-start" disabled={!sample || !isAdmin(me)} onClick={test}>Run enabled rules</Button>
        {results && (results.length === 0 ? <div className="text-xs text-muted-foreground">No matches</div> : <Code>{results.map((r) => `${r.rule_id} (${Math.round(r.confidence * 100)}%) line ${r.line}: ${r.redacted}`).join("\n")}</Code>)}
      </CardContent>
    </Card>
    {isAdmin(me) && <div className="mb-3 flex justify-end"><Button onClick={() => setOpen(true)}><Plus /> Add custom rule</Button></div>}
    <DataTable rows={data} loading={loading} error={error}
      columns={[
        { key: "name", header: "Rule", cell: (r: any) => <div><div className="font-medium">{r.name}</div><div className="font-mono text-[11px] text-muted-foreground">{r.rule_id}</div></div> },
        { key: "cat", header: "Category", cell: (r: any) => <span className="text-xs">{label(r.category)}</span> },
        { key: "sev", header: "Severity", cell: (r: any) => <SeverityBadge s={r.severity} /> },
        { key: "conf", header: "Base confidence", cell: (r: any) => <span className="text-xs">{Math.round(r.base_confidence * 100)}%{r.min_entropy ? ` · entropy ≥ ${r.min_entropy}` : ""}</span> },
        { key: "type", header: "Type", cell: (r: any) => <div className="flex gap-1">{r.builtin ? <Badge variant="secondary">built-in</Badge> : <Badge>custom</Badge>}{r.publishable && <Badge variant="outline">public by design</Badge>}</div> },
        { key: "en", header: "Enabled", cell: (r: any) => <Button size="sm" variant={r.enabled ? "secondary" : "outline"} disabled={!isAdmin(me)} onClick={() => toggle(r)}>{r.enabled ? "Enabled" : "Disabled"}</Button> },
      ]} />
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogContent wide>
        <DialogHeader><DialogTitle>Custom detection rule</DialogTitle></DialogHeader>
        <ErrorBox error={err} />
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Rule ID"><Input value={f.rule_id} onChange={(e) => setF({ ...f, rule_id: e.target.value })} placeholder="acme-internal-token" /></Field>
          <Field label="Name"><Input value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></Field>
          <Field label="Category"><Input value={f.category} onChange={(e) => setF({ ...f, category: e.target.value })} /></Field>
          <Field label="Severity"><Select value={f.severity} onChange={(v) => setF({ ...f, severity: v })} options={["critical", "high", "medium", "low", "informational"].map((s) => ({ value: s, label: s }))} /></Field>
          <div className="sm:col-span-2"><Field label="Regular expression" hint="Python syntax. Capture the secret in a group."><Input className="font-mono" value={f.pattern} onChange={(e) => setF({ ...f, pattern: e.target.value })} /></Field></div>
          <Field label="Secret group"><Input type="number" value={f.secret_group} onChange={(e) => setF({ ...f, secret_group: e.target.value })} /></Field>
          <Field label="Minimum entropy"><Input type="number" step="0.1" value={f.min_entropy} onChange={(e) => setF({ ...f, min_entropy: e.target.value })} /></Field>
          <Field label="Base confidence (0.05–0.99)"><Input type="number" step="0.05" value={f.base_confidence} onChange={(e) => setF({ ...f, base_confidence: e.target.value })} /></Field>
          <div className="sm:col-span-2"><Field label="Remediation"><Textarea value={f.remediation} onChange={(e) => setF({ ...f, remediation: e.target.value })} /></Field></div>
        </div>
        <DialogFooter><Button variant="ghost" onClick={() => setOpen(false)}>Cancel</Button><Button onClick={create}>Add rule</Button></DialogFooter>
      </DialogContent>
    </Dialog>
  </>);
}

function System() {
  const { data } = useApi<any>("/settings/system");
  if (!data) return null;
  return (
    <Card className="max-w-2xl">
      <CardHeader><CardTitle>System</CardTitle><CardDescription>Configured through environment variables (see .env.example). Read-only here.</CardDescription></CardHeader>
      <CardContent>
        <KV k="Environment" v={data.environment} />
        <KV k="SMTP" v={data.smtp_configured ? "Configured" : "Not configured (outreach can be marked as sent manually)"} />
        <KV k="Scanner user agent" v={data.scanner.user_agent} mono />
        <KV k="Timeout" v={`${data.scanner.timeout_seconds}s`} />
        <KV k="Max response size" v={`${(data.scanner.max_response_bytes / 1e6).toFixed(1)} MB`} />
        <KV k="Crawl limits" v={`${data.scanner.max_pages} pages, ${data.scanner.max_scripts} scripts per domain`} />
        <KV k="Default rate" v={`${data.scanner.default_requests_per_minute} requests/min per domain`} />
        <KV k="Allowed ports" v={data.scanner.allowed_ports.join(", ")} />
        <KV k="Private-address allowlist" v={data.scanner.private_allowlist.length ? <span className="text-amber-300">{data.scanner.private_allowlist.join(", ")} (development only)</span> : "Empty"} />
        <KV k="Session lifetime" v={`${data.session_ttl_hours} hours`} />
      </CardContent>
    </Card>
  );
}

export default function SettingsPage() {
  const me = useMe();
  return (
    <div className="mx-auto max-w-7xl">
      <PageHeader title="Settings" icon={Settings} description="Account, users and roles, secret-detection rules and system configuration." />
      <Tabs defaultValue="account">
        <TabsList>
          <TabsTrigger value="account">Account</TabsTrigger>
          {isAdmin(me) && <TabsTrigger value="users">Users</TabsTrigger>}
          <TabsTrigger value="rules">Detection rules</TabsTrigger>
          <TabsTrigger value="system">System</TabsTrigger>
        </TabsList>
        <TabsContent value="account"><Account /></TabsContent>
        {isAdmin(me) && <TabsContent value="users"><Users /></TabsContent>}
        <TabsContent value="rules"><Rules /></TabsContent>
        <TabsContent value="system"><System /></TabsContent>
      </Tabs>
    </div>
  );
}
