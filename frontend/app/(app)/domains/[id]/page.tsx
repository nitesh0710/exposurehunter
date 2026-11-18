"use client";
import * as React from "react";
import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { toast } from "sonner";
import { CheckCircle2, Globe, Lock, Pencil, Play, Radar, Trash2, XCircle } from "lucide-react";
import { api } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import { canEdit, useMe } from "@/lib/auth";
import { fmtDate, label } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Badge } from "@/components/ui/badge";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Select } from "@/components/ui/select";
import { Code, ErrorBox, KV, Loading, PageHeader, StatusBadge } from "@/components/common";
import { AuthorizationFields, type AuthFields, METHODS, RunAssessmentDialog } from "@/components/scope-forms";

export default function DomainDetail() {
  const { id } = useParams<{ id: string }>();
  const me = useMe();
  const router = useRouter();
  const { data: d, error, reload } = useApi<any>(`/domains/${id}`);
  const [edit, setEdit] = React.useState(false);
  const [auth, setAuth] = React.useState<AuthFields | null>(null);
  const [run, setRun] = React.useState(false);
  const [mon, setMon] = React.useState(false);
  const [freq, setFreq] = React.useState("weekly");
  const [err, setErr] = React.useState<string>();

  if (error) return <ErrorBox error={error} />;
  if (!d) return <Loading />;
  const p = d.profile || {};
  const tls = p.tls || {};
  const cert = tls.certificate || {};
  const dns = p.dns?.records || {};

  function openEdit() {
    setAuth({ authorization_status: d.authorization_status, authorization_basis: d.authorization_basis, authorized_by: d.authorized_by || "",
      authorization_reference: d.authorization_reference || "", authorization_date: d.authorization_date || "", expiration_date: d.expiration_date || "",
      permitted_methods: d.permitted_methods, include_subdomains: d.include_subdomains, max_requests_per_minute: d.max_requests_per_minute,
      verification_notes: d.verification_notes || "" });
    setErr(undefined);
    setEdit(true);
  }
  async function save() {
    try {
      await api(`/domains/${id}`, { method: "PATCH", body: { ...auth, authorization_date: auth!.authorization_date || null, expiration_date: auth!.expiration_date || null } });
      toast.success("Scope updated");
      setEdit(false);
      reload();
    } catch (e: any) { setErr(e.message); }
  }
  async function remove() {
    if (!confirm(`Remove ${d.domain} and all its findings, assets and secrets from ExposureHunter?`)) return;
    await api(`/domains/${id}`, { method: "DELETE" });
    toast.success("Domain removed");
    router.push("/domains");
  }
  async function createMonitoring() {
    try {
      await api("/monitoring", { body: { domain_id: id, frequency: freq } });
      toast.success("Monitoring enabled");
      setMon(false);
    } catch (e: any) { toast.error(e.message); }
  }

  return (
    <div className="mx-auto max-w-7xl">
      <PageHeader title={d.domain} icon={Globe} description={`${d.organization_name} · ${p.title || "Not scanned yet"}`}
        actions={canEdit(me) && (<>
          <Button variant="outline" onClick={openEdit}><Pencil /> Edit authorization</Button>
          <Button variant="outline" disabled={!!d.method_checks?.monitoring?.length} onClick={() => setMon(true)}
            title={d.method_checks?.monitoring?.[0]}><Radar /> Monitor</Button>
          <Button disabled={!d.scope_valid} onClick={() => setRun(true)} title={d.scope_problems?.[0]}><Play /> Run assessment</Button>
        </>)} />

      {!d.scope_valid && (
        <div className="mb-4 rounded-md border border-amber-500/30 bg-amber-500/10 p-3 text-sm text-amber-200">
          This domain cannot be scanned: {d.scope_problems.join("; ")}.
        </div>
      )}

      <div className="grid gap-4 lg:grid-cols-3">
        <Card className="lg:col-span-1">
          <CardHeader><CardTitle>Authorization scope</CardTitle></CardHeader>
          <CardContent>
            <KV k="Status" v={<StatusBadge s={d.authorization_status} />} />
            <KV k="Basis" v={label(d.authorization_basis)} />
            <KV k="Authorized by" v={d.authorized_by} />
            <KV k="Reference" v={d.authorization_reference} />
            <KV k="Valid" v={`${fmtDate(d.authorization_date)} – ${fmtDate(d.expiration_date)}`} />
            <KV k="Subdomains" v={d.include_subdomains ? "Included" : "Not included"} />
            <KV k="Rate limit" v={`${d.max_requests_per_minute} requests/min`} />
            <div className="mt-3 flex flex-col gap-1.5">
              {METHODS.map((m) => {
                const probs = d.method_checks?.[m.value] || [];
                return (
                  <div key={m.value} className="flex items-start gap-2 text-xs">
                    {probs.length === 0 ? <CheckCircle2 className="mt-0.5 size-3.5 shrink-0 text-emerald-400" /> : <XCircle className="mt-0.5 size-3.5 shrink-0 text-muted-foreground" />}
                    <div><span className="font-medium">{m.label}</span>{probs.length > 0 && <div className="text-muted-foreground">{probs[probs.length - 1]}</div>}</div>
                  </div>
                );
              })}
            </div>
            {d.verification_notes && <div className="mt-3 text-xs text-muted-foreground">{d.verification_notes}</div>}
          </CardContent>
        </Card>

        <Card className="lg:col-span-2">
          <CardHeader><CardTitle>Website profile</CardTitle></CardHeader>
          <CardContent>
            {!d.last_scanned_at ? <div className="text-sm text-muted-foreground">Run an assessment to collect the public profile.</div> : (<>
              <KV k="Title" v={p.title} />
              <KV k="Description" v={p.description} />
              <KV k="HTTP status" v={p.http_status} />
              <KV k="HTTPS" v={<span className="flex flex-wrap items-center gap-2">{p.https_available ? <Badge variant="success"><Lock className="size-3" /> Available</Badge> : <Badge variant="danger">Unavailable</Badge>}
                {p.http_redirects_to_https ? <Badge variant="success">HTTP → HTTPS redirect</Badge> : <Badge variant="warning">No HTTP → HTTPS redirect</Badge>}
                {p.tls_verify_failed && <Badge variant="danger">Certificate invalid</Badge>}</span>} />
              <KV k="Web server" v={p.server} />
              <KV k="Technologies" v={<div className="flex flex-wrap gap-1">{(p.technologies || []).map((t: string) => <Badge key={t} variant="secondary">{t}</Badge>)}</div>} />
              <KV k="security.txt" v={p.security_txt?.status === 200 ? <span>Published · {(p.security_txt.contact || []).join(", ")}{p.security_txt.expired ? " (expired)" : ""}</span> : "Not found"} />
              <KV k="Privacy policy" v={p.privacy_policy_url ? <a className="text-primary" href={p.privacy_policy_url} target="_blank" rel="noreferrer noopener">{p.privacy_policy_url}</a> : "—"} />
              <KV k="Terms of service" v={p.terms_url ? <a className="text-primary" href={p.terms_url} target="_blank" rel="noreferrer noopener">{p.terms_url}</a> : "—"} />
              <KV k="Contact page" v={p.contact_url} />
              <KV k="Public contacts" v={(p.public_emails || []).join(", ") || "—"} />
              <KV k="Robots / sitemap" v={`robots.txt ${p.robots?.status === 200 ? `(${p.robots.disallow_count} disallow)` : "not found"} · sitemap ${p.sitemap?.status === 200 ? `(${p.sitemap.url_count} URLs)` : "not found"}`} />
              <KV k="Crawl" v={`${p.pages_crawled} pages, ${p.scripts_analyzed} scripts, ${p.source_maps} source maps`} />
              <KV k="Last scanned" v={fmtDate(d.last_scanned_at, true)} />
            </>)}
          </CardContent>
        </Card>

        <Card>
          <CardHeader><CardTitle>TLS certificate</CardTitle></CardHeader>
          <CardContent>
            {!tls.host ? <div className="text-sm text-muted-foreground">Not inspected (requires the TLS inspection method).</div> : tls.error ? <ErrorBox error={tls.error} /> : (<>
              <KV k="Subject" v={cert.subject_cn} />
              <KV k="Issuer" v={`${cert.issuer_cn || ""}${cert.issuer_org ? ` (${cert.issuer_org})` : ""}`} />
              <KV k="Valid" v={`${fmtDate(cert.not_before)} – ${fmtDate(cert.not_after)} (${cert.days_remaining} days left)`} />
              <KV k="Verification" v={tls.verify_error ? <span className="text-rose-300">{tls.verify_error}</span> : <span className="text-emerald-400">Valid</span>} />
              <KV k="Protocol" v={`${tls.protocol} · ${tls.cipher}`} />
              <KV k="Legacy TLS" v={Object.entries(tls.legacy_protocols || {}).map(([k, v]) => `${k}: ${v}`).join(", ")} />
              <KV k="Key" v={`${cert.key_type} ${cert.key_size || ""} · ${cert.signature_algorithm}`} />
              <KV k="SHA-256" v={cert.sha256} mono />
            </>)}
          </CardContent>
        </Card>

        <Card>
          <CardHeader><CardTitle>DNS records</CardTitle></CardHeader>
          <CardContent>
            {!p.dns ? <div className="text-sm text-muted-foreground">Not looked up (requires the DNS lookup method).</div> : (<>
              {["A", "AAAA", "CNAME", "MX", "NS", "CAA"].map((t) => <KV key={t} k={t} v={(dns[t] || []).join(", ") || "—"} mono />)}
              <KV k="SPF" v={p.dns.spf || "none"} mono />
              <KV k="DMARC" v={(dns.DMARC || []).join(" ") || "none"} mono />
            </>)}
          </CardContent>
        </Card>

        <Card>
          <CardHeader><CardTitle>Subdomain references</CardTitle></CardHeader>
          <CardContent>
            <p className="mb-2 text-xs text-muted-foreground">Seen in public content. {d.include_subdomains ? "Subdomains are in scope." : "Not crawled: subdomains are not in scope."}</p>
            {(p.subdomain_references || []).length === 0 ? <div className="text-sm text-muted-foreground">None found</div> :
              <Code>{p.subdomain_references.join("\n")}</Code>}
            {p.browser && <div className="mt-3 text-xs text-muted-foreground">Browser inspection: {p.browser.error || `${p.browser.scripts} scripts captured, ${p.browser.blocked_requests} out-of-scope requests blocked`}</div>}
          </CardContent>
        </Card>
      </div>

      <div className="mt-4 flex flex-wrap gap-2">
        <Button asChild variant="outline"><Link href={`/findings?domain_id=${id}`}>Findings</Link></Button>
        <Button asChild variant="outline"><Link href={`/api-exposure?domain_id=${id}`}>API references</Link></Button>
        <Button asChild variant="outline"><Link href={`/secrets?domain_id=${id}`}>Potential secrets</Link></Button>
        <Button asChild variant="outline"><Link href={`/assets?domain_id=${id}`}>Assets</Link></Button>
        {canEdit(me) && <Button variant="ghost" className="ml-auto text-rose-300" onClick={remove}><Trash2 /> Remove domain</Button>}
      </div>

      <Dialog open={edit} onOpenChange={setEdit}>
        <DialogContent wide>
          <DialogHeader><DialogTitle>Edit authorization for {d.domain}</DialogTitle>
            <DialogDescription>Changes are recorded in the audit log. Revoking or expiring stops all scans and monitoring immediately.</DialogDescription></DialogHeader>
          <ErrorBox error={err} />
          {auth && <AuthorizationFields v={auth} set={(x) => setAuth((a) => ({ ...a!, ...x }))} />}
          <DialogFooter><Button variant="ghost" onClick={() => setEdit(false)}>Cancel</Button><Button onClick={save}>Save</Button></DialogFooter>
        </DialogContent>
      </Dialog>
      <Dialog open={mon} onOpenChange={setMon}>
        <DialogContent>
          <DialogHeader><DialogTitle>Monitor {d.domain}</DialogTitle>
            <DialogDescription>Re-runs the permitted passive checks on a schedule and notifies you about new exposures, header, certificate and script changes. Unchanged scripts are skipped using ETags.</DialogDescription></DialogHeader>
          <Select value={freq} onChange={setFreq} options={[{ value: "daily", label: "Daily" }, { value: "weekly", label: "Weekly" }, { value: "monthly", label: "Monthly" }]} />
          <DialogFooter><Button variant="ghost" onClick={() => setMon(false)}>Cancel</Button><Button onClick={createMonitoring}>Enable monitoring</Button></DialogFooter>
        </DialogContent>
      </Dialog>
      <RunAssessmentDialog domains={[d]} open={run} onOpenChange={setRun} onStarted={(a) => router.push(`/assessments/${a.id}`)} />
    </div>
  );
}
