"use client";
import { DiffEditor } from "@monaco-editor/react";
import type { Patch, Validation } from "../lib/api";

const LABEL: Record<string, string> = {
  passed: "Tests passed in the sandbox",
  failed: "Tests failed in the sandbox",
  timeout: "Sandbox timed out",
  tests_not_runnable:
    "Tests not runnable: a dependency is missing from the sandbox image",
  static_only: "Static checks only (Docker is not available here)",
  static_failed: "Patch failed static validation",
  error: "Validation could not run",
};

function split(diff: string) {
  const original: string[] = [];
  const modified: string[] = [];
  for (const line of diff.split("\n")) {
    if (
      line.startsWith("---") ||
      line.startsWith("+++") ||
      line.startsWith("@@")
    )
      continue;
    if (line.startsWith("-")) original.push(line.slice(1));
    else if (line.startsWith("+")) modified.push(line.slice(1));
    else {
      original.push(line.replace(/^ /, ""));
      modified.push(line.replace(/^ /, ""));
    }
  }
  return { original: original.join("\n"), modified: modified.join("\n") };
}

export default function DiffView({
  patch,
  decision,
  onDecide,
  validation,
  onValidate,
}: {
  patch: Patch;
  decision?: string | null;
  onDecide: (d: "accepted" | "rejected") => void;
  validation?: Validation | null;
  onValidate: () => void;
}) {
  if (!patch.unified_diff) return <p>This patch has no diff.</p>;
  const { original, modified } = split(patch.unified_diff);

  function download() {
    const blob = new Blob([patch.unified_diff ?? ""], { type: "text/plain" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `${patch.finding_id}.patch`;
    a.click();
    URL.revokeObjectURL(a.href);
  }

  return (
    <div style={{ marginTop: 12 }}>
      <p>{patch.description}</p>
      <DiffEditor
        height="160px"
        language="python"
        original={original}
        modified={modified}
        theme="vs-dark"
        options={{
          readOnly: true,
          renderSideBySide: true,
          minimap: { enabled: false },
        }}
      />
      <div
        style={{
          marginTop: 8,
          display: "flex",
          gap: 8,
          alignItems: "center",
          flexWrap: "wrap",
        }}
      >
        <button onClick={onValidate}>Validate patch</button>
        <button onClick={() => onDecide("rejected")}>Reject</button>
        <button onClick={() => onDecide("accepted")}>Accept</button>
        <button onClick={download}>Download patch</button>
        {decision && <b>Patch {decision}</b>}
      </div>
      {validation && (
        <div style={{ marginTop: 8 }}>
          <b>{LABEL[validation.status] ?? validation.status}</b>
          {validation.errors.map((e, i) => (
            <p key={i}>
              <small>{e}</small>
            </p>
          ))}
          {validation.sandbox?.stderr && (
            <details>
              <summary>Sandbox output</summary>
              <pre>{validation.sandbox.stderr}</pre>
            </details>
          )}
        </div>
      )}
    </div>
  );
}
