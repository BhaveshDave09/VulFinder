"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { AuthCard } from "@/components/auth/auth-card";
import { apiClient, ApiClientError } from "@/lib/api-client";

function VerifyEmailInner() {
  const searchParams = useSearchParams();
  const token = searchParams.get("token");
  const [status, setStatus] = useState<"idle" | "verifying" | "success" | "error">(
    token ? "verifying" : "error",
  );
  const [message, setMessage] = useState(token ? "Verifying your email..." : "Missing token.");

  useEffect(() => {
    if (!token) {
      return;
    }
    let cancelled = false;
    apiClient
      .verifyEmail(token)
      .then((res) => {
        if (!cancelled) {
          setStatus("success");
          setMessage(res.message);
        }
      })
      .catch((err) => {
        if (!cancelled) {
          setStatus("error");
          setMessage(err instanceof ApiClientError ? err.message : "Email verification failed.");
        }
      });
    return () => {
      cancelled = true;
    };
  }, [token]);

  return (
    <AuthCard
      title="Email verification"
      subtitle="Single-use token validation."
      footer={
        <Link href="/dashboard" className="text-[var(--vf-accent)] hover:underline">
          Continue to dashboard
        </Link>
      }
    >
      <div
        role={status === "error" ? "alert" : "status"}
        className={`rounded-[var(--vf-radius-sm)] border px-3 py-2 text-sm ${
          status === "success"
            ? "border-emerald-500/40 bg-emerald-500/10 text-emerald-300"
            : status === "error"
              ? "border-rose-500/40 bg-rose-500/10 text-rose-300"
              : "border-[var(--vf-border)] bg-[var(--vf-surface-elevated)] text-[var(--vf-text-secondary)]"
        }`}
      >
        {message}
      </div>
    </AuthCard>
  );
}

export default function VerifyEmailPage() {
  return (
    <Suspense fallback={null}>
      <VerifyEmailInner />
    </Suspense>
  );
}
