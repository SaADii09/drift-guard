import type { Metadata, Viewport } from "next";
import { IBM_Plex_Mono, IBM_Plex_Sans } from "next/font/google";
import SiteFooter from "./components/SiteFooter";
import SiteHeader from "./components/SiteHeader";
import "./globals.css";

/**
 * Root layout — the app's type pairing and the shared portfolio frame.
 *
 * Type pairing (the single strongest and cheapest identity lever the design
 * audit flagged as unused): **IBM Plex Mono** is the UI-wide default — every id,
 * port, CVE, path, rule id and metric — and **IBM Plex Sans** is used for
 * headings only. Both load through `next/font/google` with `display: "swap"`
 * and `adjustFontFallback`, and both are exposed as CSS variables so
 * `globals.css` consumes them through tokens (`--font-mono` / `--font-sans`)
 * and never names a font stack inline.
 *
 * The header and footer come from the shared portfolio frame (playbook §2):
 * identical across the five fleet apps so the portfolio reads as one body of
 * work, while the dashboard inside stays bespoke to DriftGuard.
 *
 * The skip link is the first focusable element in the document, ahead of the
 * header, so keyboard users reach the dashboard without crossing the chrome.
 */

/** UI-wide monospace: every id, port, CVE, path and metric. */
const plexMono = IBM_Plex_Mono({
  subsets: ["latin"],
  weight: ["400", "500", "600", "700"],
  variable: "--font-plex-mono",
  display: "swap",
  adjustFontFallback: true,
});

/** Headings only — the wallboard keeps its mono voice everywhere else. */
const plexSans = IBM_Plex_Sans({
  subsets: ["latin"],
  weight: ["400", "600", "700"],
  variable: "--font-plex-sans",
  display: "swap",
  adjustFontFallback: true,
});

export const metadata: Metadata = {
  title: "DriftGuard — Attack-Path Explorer",
  description:
    "Rust-powered Terraform / Dockerfile / IAM blast-radius analyzer with EPSS " +
    "risk scoring: interactive attack-path graph, SARIF findings inspector and " +
    "TerraGoat benchmark comparison.",
};

/**
 * Dark-only by design: the wallboard has no light theme, so the UA is told so
 * explicitly (form controls, scrollbars and the canvas colour all follow) and
 * the browser chrome is painted to match the `#0D1117` canvas.
 */
export const viewport: Viewport = {
  colorScheme: "dark",
  themeColor: "#0D1117",
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en" className={`${plexMono.variable} ${plexSans.variable}`}>
      <body>
        <a className="skip-link" href="#dashboard">
          Skip to dashboard
        </a>
        <SiteHeader />
        {children}
        <SiteFooter />
      </body>
    </html>
  );
}