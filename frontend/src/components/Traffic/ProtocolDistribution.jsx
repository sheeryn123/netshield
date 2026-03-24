import React, { useRef, useEffect } from 'react';
import * as d3 from 'd3';

const COLORS = ['#3b82f6', '#10b981', '#f59e0b', '#ef4444', '#8b5cf6', '#ec4899', '#06b6d4', '#84cc16'];

export default function ProtocolDistribution({ protocols = [] }) {
  const svgRef = useRef(null);
  const containerRef = useRef(null);

  useEffect(() => {
    if (!protocols.length || !svgRef.current || !containerRef.current) return;

    const container = containerRef.current;
    const width = container.clientWidth;
    const height = 250;
    const radius = Math.min(width, height) / 2 - 30;

    const svg = d3.select(svgRef.current);
    svg.selectAll('*').remove();
    svg.attr('width', width).attr('height', height);

    const g = svg.append('g').attr('transform', `translate(${width / 3},${height / 2})`);

    const pie = d3.pie().value((d) => d.count).sort(null);
    const arc = d3.arc().innerRadius(radius * 0.55).outerRadius(radius);
    const hoverArc = d3.arc().innerRadius(radius * 0.55).outerRadius(radius + 5);

    const arcs = g
      .selectAll('.arc')
      .data(pie(protocols))
      .enter()
      .append('g')
      .attr('class', 'arc');

    arcs
      .append('path')
      .attr('d', arc)
      .attr('fill', (_, i) => COLORS[i % COLORS.length])
      .attr('stroke', 'white')
      .attr('stroke-width', 2)
      .style('cursor', 'pointer')
      .on('mouseenter', function (event, d) {
        d3.select(this).transition().duration(150).attr('d', hoverArc);
      })
      .on('mouseleave', function (event, d) {
        d3.select(this).transition().duration(150).attr('d', arc);
      });

    // Center text
    g.append('text')
      .attr('text-anchor', 'middle')
      .attr('dy', '-0.3em')
      .text(protocols.reduce((sum, p) => sum + p.count, 0).toLocaleString())
      .attr('fill', '#111827')
      .attr('font-size', '18px')
      .attr('font-weight', '700');

    g.append('text')
      .attr('text-anchor', 'middle')
      .attr('dy', '1.2em')
      .text('packets')
      .attr('fill', '#6b7280')
      .attr('font-size', '11px');

    // Legend
    const legend = svg
      .append('g')
      .attr('transform', `translate(${width * 0.65}, ${20})`);

    protocols.forEach((p, i) => {
      const lg = legend.append('g').attr('transform', `translate(0, ${i * 22})`);

      lg.append('rect')
        .attr('width', 12).attr('height', 12)
        .attr('rx', 2)
        .attr('fill', COLORS[i % COLORS.length]);

      lg.append('text')
        .attr('x', 18).attr('y', 10)
        .text(`${p.protocol} (${p.percentage}%)`)
        .attr('fill', '#374151')
        .attr('font-size', '11px');
    });
  }, [protocols]);

  return (
    <div className="card">
      <h3 className="text-sm font-semibold text-gray-900 mb-4">Protocol Distribution</h3>
      <div ref={containerRef} className="w-full">
        <svg ref={svgRef} />
      </div>
    </div>
  );
}
