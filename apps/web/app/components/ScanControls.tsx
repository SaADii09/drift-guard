"use client";

/**
 * Scan controls: a scan-root input plus a Scan button.
 *
 * Submitting pushes the chosen path into the URL (`?path=…`), which re-renders
 * the dashboard with a new scan root — the graph explorer and the findings table
 * each re-fetch through their own proxy routes. Relative paths are accepted and
 * resolved server-side (see `lib/scan-path.ts`), so typing the bundled fixture
 * root is enough.
 *
 * Presentation only: the validation, the disabled logic and the URL round-trip
 * are unchanged from the original control set.
 */

import { useState, type FormEvent } from "react";
import { useRouter } from "next/navigation";
import { DEFAULT_SCAN_PATH } from "@/lib/defaults";

interface Props {
  /** Active scan root (seeded from `?path=`, or the default fixture root). */
  path: string;
}

export default function ScanControls({ path }: Props) {
  const router = useRouter();
  const [value, setValue] = useState(path);
  const [submitted, setSubmitted] = useState(false);

  const trimmed = value.trim();
  const invalid = trimmed.length === 0;

  function onSubmit(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    setSubmitted(true);
    if (invalid) return;
    router.push(`/?path=${encodeURIComponent(trimmed)}`);
  }

  return (
    <form className="controls" onSubmit={onSubmit}>
      <div className="controls-field">
        <label htmlFor="scan-root">Scan root</label>
        <input
          id="scan-root"
          name="path"
          type="text"
          value={value}
          spellCheck={false}
          autoComplete="off"
          placeholder={DEFAULT_SCAN_PATH}
          onChange={(event) => setValue(event.target.value)}
          aria-invalid={submitted && invalid}
        />
      </div>
      <button type="submit" className="primary-button" disabled={invalid}>
        Scan
      </button>
      <p className="controls-hint">
        Scans the path server-side through the scanner API. Relative paths
        resolve against the repository root.
      </p>
      {submitted && invalid ? (
        <p className="controls-error" role="alert">
          Enter a path to scan.
        </p>
      ) : null}
    </form>
  );
}