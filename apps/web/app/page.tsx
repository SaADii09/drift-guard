export default function LandingPage() {
  return (
    <main style={styles.main}>
      <h1 style={styles.h1}>DriftGuard</h1>
      <p style={styles.p}>
        Rust-powered Terraform / Dockerfile / IAM blast-radius analyzer with EPSS
        risk scoring. UI arrives in Step 6.
      </p>
    </main>
  );
}

const styles: Record<string, React.CSSProperties> = {
  main: {
    minHeight: "100vh",
    display: "flex",
    flexDirection: "column",
    alignItems: "center",
    justifyContent: "center",
    gap: "1rem",
    padding: "2rem",
    fontFamily:
      "ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif",
  },
  h1: {
    fontSize: "2.5rem",
    fontWeight: 700,
    margin: 0,
  },
  p: {
    fontSize: "1.125rem",
    lineHeight: 1.6,
    margin: 0,
    maxWidth: "40rem",
    textAlign: "center",
  },
};