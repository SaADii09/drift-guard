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

/**
 * Vertical composition, deliberately: the attack-path graph is the single focal
 * point and gets the full measure of the page, with the findings inspector and
 * the benchmark card below it. The old two-column grid put three equal-weight
 * panels side by side, which the design audit recorded as "no single focal
 * point". Stacking also means the filter row can never wrap into the table and
 * the graph gets the width its 12-node rail needs.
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
    <main className="dashboard" id="dashboard">
      <header className="masthead">
        <div className="masthead__heading">
          <p className="masthead__eyebrow">
            <span className="masthead__eyebrow-mark" aria-hidden="true" />
            driftguard · rust scanner · sarif 2.1.0
          </p>
          <h1 className="masthead__title">DriftGuard — Attack-Path Explorer</h1>
          <p className="masthead__subtitle">
            Rust-powered Terraform, Dockerfile and IAM blast-radius analysis with
            deterministic SARIF output. Point the scan root at a tree and the
            wallboard draws its attack paths.
          </p>
        </div>
        <ColdStartBanner />
      </header>

      <ScanControls key={scanPath} path={scanPath} />

      <AttackGraphExplorer path={scanPath} />

      <FindingsTable path={scanPath} />

      <BenchmarkCard />
    </main>
  );
}