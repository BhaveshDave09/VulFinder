import type { Metadata } from "next";
import type { ReactNode } from "react";
import { env } from "@/lib/env";
import { AppShell } from "@/components/app-shell";
import "./globals.css";

export const metadata: Metadata = {
  title: `${env.appName} — Application Security Platform`,
  description: "VulFinder monorepo scaffold (Phase 2).",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body>
        <AppShell>{children}</AppShell>
      </body>
    </html>
  );
}
