import type { Metadata } from "next";
import type { ReactNode } from "react";
import { env } from "@/lib/env";
import { AuthProvider } from "@/lib/auth-context";
import { AppShell } from "@/components/app-shell";
import "./globals.css";

export const metadata: Metadata = {
  title: `${env.appName} — Application Security Platform`,
  description: "VulFinder identity, multi-tenant data foundation, and dashboard.",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body>
        <AuthProvider>
          <AppShell>{children}</AppShell>
        </AuthProvider>
      </body>
    </html>
  );
}
