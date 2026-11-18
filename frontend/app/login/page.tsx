"use client";
import * as React from "react";
import { Suspense } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import { Loader2, ShieldAlert } from "lucide-react";
import { api } from "@/lib/api";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Card } from "@/components/ui/card";
import { ErrorBox, Field } from "@/components/common";

function LoginForm() {
  const router = useRouter();
  const params = useSearchParams();
  const [email, setEmail] = React.useState("");
  const [password, setPassword] = React.useState("");
  const [error, setError] = React.useState<string>();
  const [busy, setBusy] = React.useState(false);
  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(undefined);
    try {
      await api("/auth/login", { body: { email, password } });
      const next = params.get("next");
      router.replace(next && next.startsWith("/") && !next.startsWith("//") ? next : "/");
    } catch (err: any) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <form onSubmit={submit} className="flex flex-col gap-4">
      <ErrorBox error={error} />
      <Field label="Email"><Input type="email" autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} required autoFocus /></Field>
      <Field label="Password"><Input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required /></Field>
      <Button type="submit" disabled={busy}>{busy && <Loader2 className="animate-spin" />} Sign in</Button>
    </form>
  );
}

export default function LoginPage() {
  return (
    <div className="bg-grid grid min-h-screen place-items-center px-4">
      <Card className="w-full max-w-sm p-7">
        <div className="mb-6 flex items-center gap-2">
          <div className="grid size-9 place-items-center rounded-lg bg-primary/15 text-primary"><ShieldAlert className="size-5" /></div>
          <div>
            <div className="font-semibold">Exposure<span className="text-primary">Hunter</span></div>
            <div className="text-xs text-muted-foreground">Authorized security exposure intelligence</div>
          </div>
        </div>
        <Suspense><LoginForm /></Suspense>
        <p className="mt-6 text-[11px] leading-relaxed text-muted-foreground">
          Use only against domains you are authorized to assess. All actions are logged.
        </p>
      </Card>
    </div>
  );
}
