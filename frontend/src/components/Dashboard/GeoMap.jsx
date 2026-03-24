import React, { useRef, useEffect } from 'react';
import * as d3 from 'd3';

export default function GeoMap({ attacks = [] }) {
  const svgRef = useRef(null);
  const containerRef = useRef(null);

  useEffect(() => {
    if (!svgRef.current || !containerRef.current) return;

    const container = containerRef.current;
    const width = container.clientWidth;
    const height = 300;

    const svg = d3.select(svgRef.current);
    svg.selectAll('*').remove();
    svg.attr('width', width).attr('height', height);

    // Simple world map placeholder using rectangles for continents
    const bg = svg.append('rect')
      .attr('width', width)
      .attr('height', height)
      .attr('fill', '#f0f9ff')
      .attr('rx', 8);

    // Draw simplified continent outlines
    const continents = [
      { name: 'NA', x: 0.1, y: 0.2, w: 0.2, h: 0.3 },
      { name: 'SA', x: 0.15, y: 0.55, w: 0.12, h: 0.35 },
      { name: 'EU', x: 0.4, y: 0.15, w: 0.15, h: 0.2 },
      { name: 'AF', x: 0.4, y: 0.4, w: 0.15, h: 0.35 },
      { name: 'AS', x: 0.55, y: 0.15, w: 0.25, h: 0.35 },
      { name: 'OC', x: 0.7, y: 0.6, w: 0.15, h: 0.2 },
    ];

    continents.forEach((c) => {
      svg.append('rect')
        .attr('x', c.x * width)
        .attr('y', c.y * height)
        .attr('width', c.w * width)
        .attr('height', c.h * height)
        .attr('fill', '#bfdbfe')
        .attr('rx', 4)
        .attr('opacity', 0.6);
    });

    // Draw attack indicators if present
    if (attacks.length > 0) {
      attacks.forEach((attack, i) => {
        const cx = (0.2 + Math.random() * 0.6) * width;
        const cy = (0.2 + Math.random() * 0.6) * height;
        const r = Math.min(Math.max(attack.count || 1, 3), 20);

        // Pulse circle
        svg.append('circle')
          .attr('cx', cx).attr('cy', cy)
          .attr('r', r)
          .attr('fill', 'rgba(239, 68, 68, 0.3)')
          .attr('stroke', '#ef4444')
          .attr('stroke-width', 1);

        // Core dot
        svg.append('circle')
          .attr('cx', cx).attr('cy', cy)
          .attr('r', 3)
          .attr('fill', '#ef4444');
      });
    }

    // Title
    svg.append('text')
      .attr('x', 16).attr('y', 24)
      .text('Geographic Attack Map')
      .attr('fill', '#374151')
      .attr('font-size', '13px')
      .attr('font-weight', '600');

    if (attacks.length === 0) {
      svg.append('text')
        .attr('x', width / 2).attr('y', height / 2)
        .attr('text-anchor', 'middle')
        .text('No geographic attack data available')
        .attr('fill', '#9ca3af')
        .attr('font-size', '12px');
    }
  }, [attacks]);

  return (
    <div className="card p-0 overflow-hidden">
      <div ref={containerRef} className="w-full">
        <svg ref={svgRef} className="rounded-xl" />
      </div>
    </div>
  );
}
