import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import "./index.css";

class DashboardErrorBoundary extends React.Component<
  { children: React.ReactNode },
  { error: string | null }
> {
  state = { error: null as string | null };

  static getDerivedStateFromError(error: unknown) {
    return { error: error instanceof Error ? error.message : "Unknown render error" };
  }

  render() {
    if (this.state.error) {
      return (
        <main className="flex min-h-screen items-center justify-center p-6">
          <section className="max-w-xl rounded-xl border border-rose-400/30 bg-ink-900 p-6">
            <h1 className="text-lg font-semibold text-white">Dashboard render failed</h1>
            <p className="mt-2 text-sm text-rose-200">{this.state.error}</p>
            <button className="btn btn-secondary mt-4" type="button" onClick={() => location.reload()}>
              Reload dashboard
            </button>
          </section>
        </main>
      );
    }
    return this.props.children;
  }
}

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <DashboardErrorBoundary>
      <App />
    </DashboardErrorBoundary>
  </React.StrictMode>,
);
