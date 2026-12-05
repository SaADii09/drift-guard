"use client";

/**
 * Free-tier cold-start warm-up banner.
 *
 * Polls the web app's own `/api/health` proxy (never the scanner directly) every
 * 4 seconds, backing off exponentially up to 60s while the scanner is waking up.
 * A sleeping free-tier instance therefore never gets hammered, and the banner
 * explains why the first scan can take a while.
 */

import { useEffect, useState } from "react";
import { HEALTH_POLL_BASE_MS, nextHealthDelay } from "@/lib/backoff";

type HealthStatus = "checking" | "up" | "down";

interface HealthPayload {
  status?: unknown;
  version?: unknown;
}

function isHealthy(status: number, payload: HealthPayload | null): boolean {
  return status === 200 && payload?.status === "ok";
}

export default function ColdStartBanner() {
  const [status, setStatus] = useState<HealthStatus>("checking");
  const [failures, setFailures] = useState(0);
  const [version, setVersion] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let consecutiveFailures = 0;

    function schedule(delay: number): void {
      if (cancelled) return;
      timer = setTimeout(poll, delay);
    }

    async function poll(): Promise<void> {
      let healthy = false;
      let nextVersion: string | null = null;

      try {
        const response = await fetch("/api/health", { cache: "no-store" });
        const payload = (await response
          .json()
          .catch(() => null)) as HealthPayload | null;
        healthy = isHealthy(response.status, payload);
        if (typeof payload?.version === "string") nextVersion = payload.version;
      } catch {
        healthy = false;
      }

      if (cancelled) return;

      consecutiveFailures = healthy ? 0 : consecutiveFailures + 1;
      setStatus(healthy ? "up" : "down");
      setFailures(consecutiveFailures);
      setVersion(nextVersion);
      // First failure polls again at the base cadence; each further failure
      // doubles the wait until the 60s cap.
      schedule(nextHealthDelay(consecutiveFailures - 1));
    }

    poll();

    return () => {
      cancelled = true;
      if (timer) clearTimeout(timer);
    };
  }, []);

  if (status === "checking") {
    return (
      <div className="banner banner--checking" role="status">
        <span className="banner-dot banner-dot--idle" aria-hidden="true" />
        <span className="banner-text">Checking scanner API…</span>
      </div>
    );
  }

  if (status === "up") {
    return (
      <div className="banner banner--up" role="status">
        <span className="banner-dot banner-dot--healthy" aria-hidden="true" />
        <span className="banner-text">
          API healthy{version ? ` · v${version}` : ""}
        </span>
      </div>
    );
  }

  const retryInSeconds = Math.round(nextHealthDelay(failures - 1) / 1000);
  const retryHint =
    retryInSeconds >= 1 ? ` · retrying in ${retryInSeconds}s` : " · retrying";

  return (
    <div className="banner banner--warm" role="status">
      <span className="banner-dot banner-dot--sleeping" aria-hidden="true" />
      <span className="banner-text">
        Scanner API is waking up… free-tier cold start — retrying
        {retryHint}
      </span>
    </div>
  );
}

/** Exported for documentation/tests of the polling cadence. */
export const HEALTH_POLL_INTERVAL_MS = HEALTH_POLL_BASE_MS;