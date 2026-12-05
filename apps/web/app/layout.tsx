import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "DriftGuard — Attack-Path Explorer",
  description:
    "Rust-powered Terraform / Dockerfile / IAM blast-radius analyzer with EPSS " +
    "risk scoring: interactive attack-path graph, SARIF findings inspector and " +
    "TerraGoat benchmark comparison.",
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