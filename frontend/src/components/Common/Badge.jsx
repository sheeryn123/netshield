import React from 'react';
import { clsx } from 'clsx';

const colorMap = {
  critical: 'bg-red-100 text-red-700 ring-red-600/20',
  high: 'bg-orange-100 text-orange-700 ring-orange-600/20',
  medium: 'bg-amber-100 text-amber-700 ring-amber-600/20',
  low: 'bg-blue-100 text-blue-700 ring-blue-600/20',
  info: 'bg-gray-100 text-gray-600 ring-gray-500/20',
  success: 'bg-green-100 text-green-700 ring-green-600/20',
  normal: 'bg-green-100 text-green-700 ring-green-600/20',
  dos: 'bg-red-100 text-red-700 ring-red-600/20',
  probe: 'bg-amber-100 text-amber-700 ring-amber-600/20',
  r2l: 'bg-orange-100 text-orange-700 ring-orange-600/20',
  u2r: 'bg-red-100 text-red-800 ring-red-700/20',
  open: 'bg-yellow-100 text-yellow-700 ring-yellow-600/20',
  investigating: 'bg-blue-100 text-blue-700 ring-blue-600/20',
  resolved: 'bg-green-100 text-green-700 ring-green-600/20',
  false_positive: 'bg-gray-100 text-gray-600 ring-gray-500/20',
  escalated: 'bg-purple-100 text-purple-700 ring-purple-600/20',
};

export default function Badge({ children, color = 'info', className = '' }) {
  const colorClass = colorMap[color] || colorMap.info;

  return (
    <span
      className={clsx(
        'inline-flex items-center rounded-md px-2 py-0.5 text-xs font-medium ring-1 ring-inset',
        colorClass,
        className
      )}
    >
      {children}
    </span>
  );
}
