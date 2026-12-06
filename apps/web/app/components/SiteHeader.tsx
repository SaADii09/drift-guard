/**
 * Portfolio frame — site header.
 *
 * Part of the *shared chrome* required by the design playbook (§2): identical
 * across the five fleet apps so the portfolio reads as one body of work, while
 * the interior of each app stays bespoke. Nothing in this file knows anything
 * about DriftGuard — that is the point.
 *
 * Contents are the playbook's exact contract: the `SAAD AHMAD` wordmark
 * top-left, and the `Work · Resume · Contact` nav top-right. The wordmark is
 * deliberately NOT an `h1` (the dashboard page owns the single `h1`) and carries
 * no heading role at all, so the document outline stays clean.
 *
 * Link targets are the three verified destinations this repo documents
 * (see `PROJECTS_ROADMAP.md` for the portfolio site and
 * `JOB-2026-27/docs/ORCHESTRATOR_PLAYBOOK.md` for the LinkedIn URL — which is
 * explicitly `saadahmad879`, never `saad-ahmad`).
 */

/** Portfolio-frame destinations. Verified; do not "correct" them from memory. */
const PORTFOLIO_LINKS = [
  { label: "Work", href: "https://portfolio-2026-sp9k.vercel.app/" },
  { label: "Resume", href: "https://github.com/saadii09" },
  { label: "Contact", href: "https://www.linkedin.com/in/saadahmad879/" },
] as const;

export default function SiteHeader() {
  return (
    <header className="site-header">
      <div className="site-header__inner">
        <a className="wordmark" href="https://portfolio-2026-sp9k.vercel.app/">
          <span className="wordmark__mark" aria-hidden="true" />
          <span className="wordmark__text">SAAD AHMAD</span>
        </a>

        <nav className="site-nav" aria-label="Portfolio">
          <ul className="site-nav__list">
            {PORTFOLIO_LINKS.map((link, index) => (
              <li key={link.label} className="site-nav__item">
                {index > 0 ? (
                  <span className="site-nav__sep" aria-hidden="true">
                    ·
                  </span>
                ) : null}
                <a
                  className="site-nav__link"
                  href={link.href}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  {link.label}
                </a>
              </li>
            ))}
          </ul>
        </nav>
      </div>
    </header>
  );
}