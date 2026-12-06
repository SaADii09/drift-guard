/**
 * Portfolio frame — site footer.
 *
 * Part of the *shared chrome* required by the design playbook (§2): identical
 * shape across the five fleet apps. Carries the three things the playbook
 * names — the repo name, a one-line "what it proves", and the GitHub handle —
 * plus, for this app only, the two honest provenance notes that keep the
 * dashboard from ever reading as something it is not.
 *
 * The "what it proves" line is a claim about the repo, not a metric: it is the
 * same one-line positioning the project roadmap uses, and it makes no claim
 * about any live scan.
 */

const GITHUB_HANDLE = "saadii09";

export default function SiteFooter() {
  return (
    <footer className="site-footer">
      <div className="site-footer__inner">
        <div className="site-footer__frame">
          <p className="site-footer__wordmark">SAAD AHMAD</p>
          <p className="site-footer__claim">
            DriftGuard — Rust Terraform, Dockerfile and IAM blast-radius
            analysis with deterministic SARIF output.
          </p>
        </div>

        <a
          className="site-footer__handle"
          href={`https://github.com/${GITHUB_HANDLE}`}
          target="_blank"
          rel="noopener noreferrer"
        >
          github.com/{GITHUB_HANDLE}
        </a>
      </div>

      <div className="site-footer__provenance">
        <p>
          Scanner requests are proxied server-side through this app&apos;s{" "}
          <code>/api</code> routes (default{" "}
          <code>http://127.0.0.1:8190</code>, override with{" "}
          <code>SCANNER_API_URL</code>), so the browser never talks to the
          scanner directly. When the scanner is asleep the panels degrade into
          their designed states — they never imply a scan succeeded.
        </p>
        <p>
          The TerraGoat benchmark card is a static artifact read from the
          committed <code>benchmarks/results.json</code>: it describes the last
          recorded benchmark run, not the scan on screen. Trivy and Checkov
          figures are labelled references that were never measured here.
        </p>
      </div>
    </footer>
  );
}