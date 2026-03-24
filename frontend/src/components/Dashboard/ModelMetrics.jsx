import React from 'react';
import { Cpu } from 'lucide-react';

export default function ModelMetrics({ metrics = [] }) {
  if (!metrics.length) {
    return (
      <div className="card">
        <h3 className="text-sm font-semibold text-gray-900 mb-4">Model Performance</h3>
        <p className="text-sm text-gray-500 text-center py-4">No model metrics available</p>
      </div>
    );
  }

  return (
    <div className="card">
      <h3 className="text-sm font-semibold text-gray-900 mb-4">Model Performance</h3>
      <div className="space-y-4">
        {metrics.map((model, idx) => (
          <div key={idx} className="p-3 bg-gray-50 rounded-lg">
            <div className="flex items-center gap-2 mb-3">
              <Cpu className="w-4 h-4 text-brand-600" />
              <span className="text-sm font-medium text-gray-900">{model.model_name}</span>
              <span className="text-xs text-gray-400">v{model.version}</span>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <MetricBar label="Accuracy" value={model.accuracy} />
              <MetricBar label="Precision" value={model.precision} />
              <MetricBar label="Recall" value={model.recall} />
              <MetricBar label="F1 Score" value={model.f1_score} />
            </div>
            <div className="flex justify-between mt-3 text-xs text-gray-500">
              <span>Predictions today: {model.predictions_today}</span>
              <span>Avg inference: {model.avg_inference_time_ms}ms</span>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

function MetricBar({ label, value }) {
  const pct = Math.round(value * 100);
  const color = pct >= 90 ? 'bg-green-500' : pct >= 70 ? 'bg-amber-500' : 'bg-red-500';

  return (
    <div>
      <div className="flex justify-between text-xs mb-1">
        <span className="text-gray-600">{label}</span>
        <span className="font-medium text-gray-900">{pct}%</span>
      </div>
      <div className="h-1.5 bg-gray-200 rounded-full overflow-hidden">
        <div className={`h-full rounded-full ${color}`} style={{ width: `${pct}%` }} />
      </div>
    </div>
  );
}
