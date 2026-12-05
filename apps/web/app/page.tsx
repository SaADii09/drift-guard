import type { Metadata } from "next";
import AttackGraphExplorer from "./components/AttackGraphExplorer";
import BenchmarkCard from "./components/BenchmarkCard";
import ColdStartBanner from "./components/ColdStartBanner";
import FindingsTable from "./components/FindingsTable";
import ScanControls from "./components/ScanControls";
import { DEFAULT_SCAN_PATH } from "@/lib/defaults";

/**
 * The dashboard is always rendered per request: the data panels fetch through
 * the local proxy routes, so the build never needs the scanner API to be up.
 */
export const dynamic = "force-dynamic";

export const metadata: Metadata = {
  title: "DriftGuard — Attack-Path Explorer",
  description:
    "Interactive attack-path graph, SARIF findings inspector, and TerraGoat " +
    "benchmark comparison for the DriftGuard Rust blast-radius scanner.",
};

interface DashboardPageProps {
  searchParams: Promise<Record<string, string | string[] | undefined>>;
}

export default async function DashboardPage({
  searchParams,
}: DashboardPageProps) {
  const params = await searchParams;
  const requested = typeof params.path === "string" ? params.path : null;
  const scanPath =
    requested && requested.trim().length > 0 ? requested : DEFAULT_SCAN_PATH;

  return (
    <main className="dashboard">
      <header className="dashboard-header">
        <div className="dashboard-heading">
          <h1 className="dashboard-title">DriftGuard — Attack-Path Explorer</h1>
          <p className="dashboard-subtitle">
            Rust-powered Terraform, Dockerfile and IAM blast-radius analysis with
            deterministic SARIF output.
          </p>
        </div>
        <ColdStartBanner />
      </header>

      <ScanControls key={scanPath} path={scanPath} />

      <div className="dashboard-grid">
        <AttackGraphExplorer path={scanPath} />
        <FindingsTable path={scanPath} />
      </div>

      <BenchmarkCard />

      <footer className="dashboard-footer">
        <p>
          Scanner requests are proxied server-side through <code>/api</code>{" "}
          (default <code>http://127.0.0.1:8190</code>, override with{" "}
          <code>SCANNER_API_URL</code>), so the browser never talks to the
          scanner directly.
        </p>
      </footer>
    </main>
  );
}