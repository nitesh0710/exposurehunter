"use client";
import * as React from "react";
import Link from "next/link";
import { ShieldCheck } from "lucide-react";
import { useApi } from "@/lib/hooks";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Empty, Loading, PageHeader, SeverityBadge } from "@/components/common";
import { FindingsTable } from "@/components/findings-table";

const CHECKS: [string, string, string][] = [
  ["missing-csp", "Content-Security-Policy", "headers"], ["missing-hsts", "Strict-Transport-Security", "headers"],
  ["missing-xcto", "X-Content-Type-Options", "headers"], ["missing-referrer-policy", "Referrer-Policy", "headers"],
  ["missing-permissions-policy", "Permissions-Policy", "headers"], ["missing-frame-protection", "Clickjacking protection", "headers"],
  ["insecure-cookie", "Cookie attributes", "cookies"], ["no-https-redirect", "HTTP → HTTPS redirect", "transport"],
  ["tls-cert-expired", "Certificate not expired", "tls"], ["tls-cert-invalid", "Certificate validates", "tls"],
  ["tls-legacy-protocols", "No legacy TLS", "tls"], ["directory-listing", "No directory listing", "exposure"],
  ["debug-output", "No debug output", "exposure"], ["public-source-map", "No public source maps", "exposure"],
  ["missing-security-txt", "security.txt published", "information"],
];

export default function SecurityAnalysis() {
  const { data: domains } = useApi<any>("/domains?page_size=200");
  const { data: findings } = useApi<any>("/findings?page_size=200&category=headers,cookies,transport,tls,exposure,information&status=open,in_review,confirmed");
  const scanned = (domains?.items || []).filter((d: any) => d.last_scanned_at);
  const byDomain: Record<string, Record<string, any>> = {};
  (findings?.items || []).forEach((f: any) => { (byDomain[f.domain_id] ||= {})[f.check_id] = f; });
  return (
    <div className="mx-auto max-w-7xl">
      <PageHeader title="Website Security Analysis" icon={ShieldCheck}
        description="Publicly observable configuration: security headers, cookies, HTTPS behavior, TLS, and exposure indicators. robots.txt and sitemaps are informational, not vulnerabilities." />
      <Card className="mb-6 overflow-hidden">
        <CardHeader><CardTitle>Configuration posture by domain</CardTitle></CardHeader>
        <CardContent className="overflow-x-auto p-0">
          {!domains || !findings ? <Loading /> : scanned.length === 0 ? <Empty title="No scanned domains yet" /> : (
            <table className="w-full text-xs">
              <thead><tr className="border-b"><th className="sticky left-0 bg-card px-3 py-2 text-left font-semibold text-muted-foreground">Check</th>
                {scanned.map((d: any) => <th key={d.id} className="px-3 py-2 text-left font-semibold"><Link className="hover:text-primary" href={`/domains/${d.id}`}>{d.domain}</Link></th>)}</tr></thead>
              <tbody>
                {CHECKS.map(([id, name]) => (
                  <tr key={id} className="border-b last:border-0">
                    <td className="sticky left-0 bg-card px-3 py-2 text-muted-foreground">{name}</td>
                    {scanned.map((d: any) => {
                      const f = byDomain[d.id]?.[id];
                      const notTested = id.startsWith("tls-") && !d.profile?.tls && !(id === "tls-cert-invalid" && d.profile?.tls_verify_failed);
                      return <td key={d.id} className="px-3 py-2">{f ? <Link href={`/findings/${f.id}`}><SeverityBadge s={f.severity} /></Link> : notTested ? <span className="text-muted-foreground">not tested</span> : <span className="text-emerald-400">pass</span>}</td>;
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </CardContent>
      </Card>
      <FindingsTable lockCategories="headers,cookies,transport,tls,exposure,information" />
    </div>
  );
}
