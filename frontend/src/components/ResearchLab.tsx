import { useEffect, useState } from "react";
import { api, ApiError } from "../api";
import type { ModelEvaluationOut, QuantumExperimentOut } from "../types";

export function ResearchLab() {
  const [mlEval, setMlEval] = useState<ModelEvaluationOut | null>(null);
  const [experiments, setExperiments] = useState<QuantumExperimentOut[]>([]);
  const [sampleCount, setSampleCount] = useState(60);
  const [shots, setShots] = useState(1024);
  const [seed, setSeed] = useState(42);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    Promise.all([api.getMlEvaluation(), api.listQuantumExperiments()])
      .then(([evalRes, qList]) => {
        setMlEval(evalRes);
        setExperiments(qList);
      })
      .catch((err) =>
        setError(
          err instanceof ApiError ? err.message : "Failed to load research lab."
        )
      );
  }, []);

  async function handleRunQuantum() {
    setError(null);
    setRunning(true);
    try {
      const exp = await api.runQuantumExperiment({
        sample_count: sampleCount,
        shots,
        random_seed: seed,
      });
      setExperiments((prev) => [exp, ...prev]);
    } catch (err) {
      setError(
        err instanceof ApiError ? err.message : "Quantum experiment failed."
      );
    } finally {
      setRunning(false);
    }
  }

  return (
    <div className="space-y-8">
      {error && (
        <div className="rounded-lg border border-rose-800 bg-rose-950/60 px-4 py-2 text-xs text-rose-200">
          {error}
        </div>
      )}

      {/* Quantum Computing Lab (Track B) */}
      <section className="rounded-xl border border-slate-800 bg-slate-900/75 p-6 space-y-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <span className="inline-block rounded-full bg-indigo-950 px-3 py-0.5 text-[11px] font-semibold text-indigo-300 ring-1 ring-indigo-800">
              Quantum Research Track B • Isolated from Production Workflows
            </span>
            <h2 className="mt-2 text-xl font-bold text-white">
              Quantum-Kernel vs. Classical Baselines
            </h2>
            <p className="mt-1 text-xs text-slate-400">
              Runs a small 4-qubit ZZFeatureMap quantum-kernel classifier on a
              reduced 4-feature package-risk subset and compares against Classical
              RBF-SVM and Random Forest on the exact same split.
            </p>
          </div>

          <div className="flex flex-wrap items-end gap-3 text-xs">
            <label className="block">
              <span className="mb-1 block text-slate-400">Samples (24–80)</span>
              <input
                type="number"
                min={24}
                max={80}
                value={sampleCount}
                onChange={(e) => setSampleCount(Number(e.target.value))}
                className="w-24 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
              />
            </label>
            <label className="block">
              <span className="mb-1 block text-slate-400">Shots</span>
              <input
                type="number"
                min={128}
                max={4096}
                step={128}
                value={shots}
                onChange={(e) => setShots(Number(e.target.value))}
                className="w-24 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
              />
            </label>
            <label className="block">
              <span className="mb-1 block text-slate-400">Seed</span>
              <input
                type="number"
                min={0}
                max={9999}
                value={seed}
                onChange={(e) => setSeed(Number(e.target.value))}
                className="w-20 rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1.5 text-white"
              />
            </label>
            <button
              type="button"
              disabled={running}
              onClick={() => void handleRunQuantum()}
              className="rounded-lg bg-indigo-600 px-4 py-2 font-semibold text-white hover:bg-indigo-500 disabled:opacity-50"
            >
              {running ? "Running Simulation..." : "Run Experiment"}
            </button>
          </div>
        </div>

        {experiments.length === 0 ? (
          <div className="rounded-lg border border-dashed border-slate-800 p-8 text-center text-xs text-slate-500">
            No quantum experiments recorded yet. Click &ldquo;Run Experiment&rdquo;
            to benchmark the 4-qubit ZZFeatureMap kernel against classical baselines.
          </div>
        ) : (
          <div className="space-y-4">
            {experiments.map((exp) => (
              <div
                key={exp.id}
                className="rounded-xl border border-slate-800 bg-slate-950 p-4 text-xs space-y-3"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="font-semibold text-white">
                    {exp.ansatz_or_kernel} (n={exp.sample_count}, shots={exp.shots},
                    depth={exp.circuit_depth}, seed={exp.random_seed})
                  </div>
                  <span className="font-mono text-[11px] text-indigo-300">
                    {exp.backend_name}
                  </span>
                </div>

                <div className="overflow-x-auto">
                  <table className="w-full text-left text-xs">
                    <thead className="border-b border-slate-800 text-slate-400">
                      <tr>
                        <th className="py-1.5 pr-4">Model</th>
                        <th className="py-1.5 pr-4">Accuracy</th>
                        <th className="py-1.5 pr-4">Precision</th>
                        <th className="py-1.5 pr-4">Recall</th>
                        <th className="py-1.5 pr-4">F1</th>
                        <th className="py-1.5 pr-4">PR-AUC</th>
                        <th className="py-1.5">Runtime (ms)</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800 font-mono">
                      <tr>
                        <td className="py-2 pr-4 font-sans font-medium text-indigo-300">
                          Quantum Kernel SVC
                        </td>
                        <td className="py-2 pr-4">{exp.quantum_metrics.accuracy}</td>
                        <td className="py-2 pr-4">{exp.quantum_metrics.precision}</td>
                        <td className="py-2 pr-4">{exp.quantum_metrics.recall}</td>
                        <td className="py-2 pr-4">{exp.quantum_metrics.f1}</td>
                        <td className="py-2 pr-4">{exp.quantum_metrics.pr_auc}</td>
                        <td className="py-2">{exp.quantum_metrics.runtime_ms} ms</td>
                      </tr>
                      <tr>
                        <td className="py-2 pr-4 font-sans font-medium text-slate-200">
                          Classical RBF-SVM
                        </td>
                        <td className="py-2 pr-4">{exp.classical_svm_metrics.accuracy}</td>
                        <td className="py-2 pr-4">{exp.classical_svm_metrics.precision}</td>
                        <td className="py-2 pr-4">{exp.classical_svm_metrics.recall}</td>
                        <td className="py-2 pr-4">{exp.classical_svm_metrics.f1}</td>
                        <td className="py-2 pr-4">{exp.classical_svm_metrics.pr_auc}</td>
                        <td className="py-2">{exp.classical_svm_metrics.runtime_ms} ms</td>
                      </tr>
                      <tr>
                        <td className="py-2 pr-4 font-sans font-medium text-emerald-300">
                          Classical Random Forest
                        </td>
                        <td className="py-2 pr-4">{exp.classical_rf_metrics.accuracy}</td>
                        <td className="py-2 pr-4">{exp.classical_rf_metrics.precision}</td>
                        <td className="py-2 pr-4">{exp.classical_rf_metrics.recall}</td>
                        <td className="py-2 pr-4">{exp.classical_rf_metrics.f1}</td>
                        <td className="py-2 pr-4">{exp.classical_rf_metrics.pr_auc}</td>
                        <td className="py-2">{exp.classical_rf_metrics.runtime_ms} ms</td>
                      </tr>
                    </tbody>
                  </table>
                </div>

                <div className="grid gap-2.5 sm:grid-cols-3 pt-1">
                  {[
                    {
                      label: "Quantum Kernel SVC",
                      acc: exp.quantum_metrics.accuracy,
                      ms: exp.quantum_metrics.runtime_ms,
                      bar: "bg-indigo-500",
                    },
                    {
                      label: "Classical RBF-SVM",
                      acc: exp.classical_svm_metrics.accuracy,
                      ms: exp.classical_svm_metrics.runtime_ms,
                      bar: "bg-sky-400",
                    },
                    {
                      label: "Classical Random Forest",
                      acc: exp.classical_rf_metrics.accuracy,
                      ms: exp.classical_rf_metrics.runtime_ms,
                      bar: "bg-emerald-400",
                    },
                  ].map((item) => (
                    <div
                      key={item.label}
                      className="rounded-xl border border-slate-800/80 bg-slate-900/70 p-3"
                    >
                      <div className="flex items-center justify-between text-[11px]">
                        <span className="font-medium text-slate-200">{item.label}</span>
                        <span className="font-mono text-white">
                          {Math.round(item.acc * 100)}%
                        </span>
                      </div>
                      <div className="mt-1.5 h-2 overflow-hidden rounded-full bg-slate-950">
                        <div
                          style={{ width: `${Math.round(item.acc * 100)}%` }}
                          className={`h-full rounded-full ${item.bar}`}
                        />
                      </div>
                      <div className="mt-1 font-mono text-[10px] text-slate-400">
                        Runtime: {item.ms} ms
                      </div>
                    </div>
                  ))}
                </div>

                <div className="rounded bg-slate-900/90 px-3 py-2 text-[11px] text-slate-400">
                  <strong>Scientific Limitations:</strong> {exp.limitations_note}
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      {/* ML Anomaly Benchmark & Dataset Governance (Phase 5) */}
      {mlEval && (
        <section className="rounded-xl border border-slate-800 bg-slate-900/75 p-6 space-y-5">
          <div>
            <span className="inline-block rounded-full bg-violet-950 px-3 py-0.5 text-[11px] font-semibold text-violet-300 ring-1 ring-violet-800">
              AI / ML Evaluation Report • {mlEval.model_version}
            </span>
            <h2 className="mt-2 text-xl font-bold text-white">
              Package Anomaly Baseline Benchmarks
            </h2>
            <p className="mt-1 text-xs text-slate-400">
              Dataset: <code>{mlEval.dataset.dataset_name}</code> (
              {mlEval.dataset.total_samples} samples: {mlEval.dataset.train_samples}{" "}
              train / {mlEval.dataset.test_samples} test •{" "}
              {mlEval.dataset.split_strategy})
            </p>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="py-2 pr-4">Model</th>
                  <th className="py-2 pr-4">Precision</th>
                  <th className="py-2 pr-4">Recall</th>
                  <th className="py-2 pr-4">F1</th>
                  <th className="py-2 pr-4">PR-AUC</th>
                  <th className="py-2 pr-4">ROC-AUC</th>
                  <th className="py-2 pr-4">FPR</th>
                  <th className="py-2">Confusion (TN/FP/FN/TP)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800 font-mono">
                {Object.entries(mlEval.models).map(([name, m]) => (
                  <tr key={name}>
                    <td className="py-2 pr-4 font-sans font-medium capitalize text-white">
                      {name.replace(/_/g, " ")}
                    </td>
                    <td className="py-2 pr-4">{m.precision}</td>
                    <td className="py-2 pr-4">{m.recall}</td>
                    <td className="py-2 pr-4">{m.f1}</td>
                    <td className="py-2 pr-4">{m.pr_auc}</td>
                    <td className="py-2 pr-4">{m.roc_auc}</td>
                    <td className="py-2 pr-4">{m.false_positive_rate}</td>
                    <td className="py-2 text-slate-400">
                      {m.confusion_matrix.tn}/{m.confusion_matrix.fp}/
                      {m.confusion_matrix.fn}/{m.confusion_matrix.tp}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <div className="rounded-lg border border-slate-800 bg-slate-950 p-3 text-[11px] text-slate-400">
            <strong>Dataset Governance &amp; Limitations:</strong>{" "}
            {mlEval.dataset.limitations} ({mlEval.dataset.license})
          </div>
        </section>
      )}
    </div>
  );
}
