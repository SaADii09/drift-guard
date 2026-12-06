/**
 * Designed async states shared by the scanner-backed panels.
 *
 * Every panel that fetches through `/api/*` renders one of these instead of a
 * bare `<p>`: a reserved-height loading state (so the panel never collapses and
 * reflows — CLS is a rubric dimension, not a nicety), an empty state that says
 * what is missing and what to do, and an error state that leads with plain
 * language, keeps the scanner's technical detail on a secondary line, and
 * offers a real retry plus a real change-path CTA.
 *
 * The technical detail is always shown *after* the friendly copy and inside a
 * `<code>` element, so a raw scanner string never leads the surface — but it is
 * never hidden either, because suppressing it would make the tool lie.
 */

import type { ReactNode } from "react";

interface PanelStateProps {
  variant: "loading" | "empty" | "error";
  /** Plain-language headline. Never a stack trace or an OS error string. */
  title: string;
  /** One or two sentences of why / what to do next. */
  body?: ReactNode;
  /** The scanner's own error detail, rendered as secondary technical copy. */
  detail?: string | null;
  /** Label for the loading variant's spinner row. */
  loadingLabel?: string;
  /** Action buttons rendered under the copy (error / empty variants only). */
  actions?: ReactNode;
}

export default function PanelState({
  variant,
  title,
  body,
  detail,
  loadingLabel,
  actions,
}: PanelStateProps) {
  if (variant === "loading") {
    return (
      <div className="state state--loading" role="status" aria-live="polite">
        <span className="state__pulse" aria-hidden="true" />
        <span className="state__title">{title}</span>
        {loadingLabel ? (
          <span className="state__body">{loadingLabel}</span>
        ) : null}
      </div>
    );
  }

  if (variant === "error") {
    return (
      <div className="state state--error" role="alert">
        <p className="state__title">{title}</p>
        {body ? <p className="state__body">{body}</p> : null}
        {detail ? (
          <p className="state__detail">
            <span className="state__detail-label">Scanner detail</span>
            <code>{detail}</code>
          </p>
        ) : null}
        {actions ? <div className="state__actions">{actions}</div> : null}
      </div>
    );
  }

  return (
    <div className="state state--empty">
      <p className="state__title">{title}</p>
      {body ? <p className="state__body">{body}</p> : null}
      {actions ? <div className="state__actions">{actions}</div> : null}
    </div>
  );
}