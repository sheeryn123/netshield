import React, { useRef, useEffect } from 'react';
import * as d3 from 'd3';

export default function TrafficChart({ data = [] }) {
  const svgRef = useRef(null);
  const containerRef = useRef(null);

  useEffect(() => {
    if (!data.length || !svgRef.current || !containerRef.current) return;

    const container = containerRef.current;
    const width = container.clientWidth;
    const height = 280;
    const margin = { top: 20, right: 30, bottom: 40, left: 50 };

    const svg = d3.select(svgRef.current);
    svg.selectAll('*').remove();
    svg.attr('width', width).attr('height', height);

    const innerWidth = width - margin.left - margin.right;
    const innerHeight = height - margin.top - margin.bottom;

    const g = svg
      .append('g')
      .attr('transform', `translate(${margin.left},${margin.top})`);

    const parseTime = (d) => new Date(d.hour);
    const parsedData = data.map((d) => ({
      time: parseTime(d),
      total: d.total_packets,
      threats: d.threats,
      anomalies: d.anomalies,
    }));

    const x = d3
      .scaleTime()
      .domain(d3.extent(parsedData, (d) => d.time))
      .range([0, innerWidth]);

    const y = d3
      .scaleLinear()
      .domain([0, d3.max(parsedData, (d) => d.total) * 1.1 || 10])
      .nice()
      .range([innerHeight, 0]);

    // Grid lines
    g.append('g')
      .attr('class', 'grid')
      .call(d3.axisLeft(y).tickSize(-innerWidth).tickFormat(''))
      .selectAll('line')
      .attr('stroke', '#e5e7eb')
      .attr('stroke-dasharray', '3,3');

    g.selectAll('.grid .domain').remove();

    // Area for total traffic
    const area = d3
      .area()
      .x((d) => x(d.time))
      .y0(innerHeight)
      .y1((d) => y(d.total))
      .curve(d3.curveMonotoneX);

    g.append('path')
      .datum(parsedData)
      .attr('fill', '#dbeafe')
      .attr('d', area);

    // Line for total
    const line = d3
      .line()
      .x((d) => x(d.time))
      .y((d) => y(d.total))
      .curve(d3.curveMonotoneX);

    g.append('path')
      .datum(parsedData)
      .attr('fill', 'none')
      .attr('stroke', '#3b82f6')
      .attr('stroke-width', 2)
      .attr('d', line);

    // Line for threats
    const threatLine = d3
      .line()
      .x((d) => x(d.time))
      .y((d) => y(d.threats))
      .curve(d3.curveMonotoneX);

    g.append('path')
      .datum(parsedData)
      .attr('fill', 'none')
      .attr('stroke', '#ef4444')
      .attr('stroke-width', 2)
      .attr('stroke-dasharray', '5,3')
      .attr('d', threatLine);

    // Axes
    g.append('g')
      .attr('transform', `translate(0,${innerHeight})`)
      .call(
        d3
          .axisBottom(x)
          .ticks(6)
          .tickFormat(d3.timeFormat('%H:%M'))
      )
      .selectAll('text')
      .attr('fill', '#6b7280')
      .attr('font-size', '11px');

    g.append('g')
      .call(d3.axisLeft(y).ticks(5))
      .selectAll('text')
      .attr('fill', '#6b7280')
      .attr('font-size', '11px');

    // Legend
    const legend = svg.append('g').attr('transform', `translate(${margin.left + 10}, 12)`);

    [
      { label: 'Total Packets', color: '#3b82f6' },
      { label: 'Threats', color: '#ef4444' },
    ].forEach((item, i) => {
      const lg = legend.append('g').attr('transform', `translate(${i * 130}, 0)`);
      lg.append('line')
        .attr('x1', 0).attr('x2', 16)
        .attr('y1', 0).attr('y2', 0)
        .attr('stroke', item.color)
        .attr('stroke-width', 2);
      lg.append('text')
        .attr('x', 20).attr('y', 4)
        .text(item.label)
        .attr('fill', '#6b7280')
        .attr('font-size', '11px');
    });
  }, [data]);

  return (
    <div className="card">
      <h3 className="text-sm font-semibold text-gray-900 mb-4">Traffic Over Time</h3>
      <div ref={containerRef} className="w-full">
        <svg ref={svgRef} />
      </div>
    </div>
  );
}
