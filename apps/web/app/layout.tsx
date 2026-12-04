import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "DriftGuard — IaC Blast-Radius Analyzer",
  description:
    "Rust-powered Terraform / Dockerfile / IAM blast-radius analyzer with EPSS risk scoring.",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}