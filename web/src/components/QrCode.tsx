import { useMemo } from "react";
import { encode } from "uqr";

/** The QR code as SVG squares, with the 4-module quiet zone the QR spec asks for. */
export function QrCode({ text, label, size }: { text: string; label: string; size: number }) {
  const qr = useMemo(() => encode(text, { border: 4 }), [text]);
  return (
    <svg
      role="img"
      aria-label={label}
      width={size}
      height={size}
      viewBox={`0 0 ${qr.size} ${qr.size}`}
      shapeRendering="crispEdges"
      style={{ flex: "none", background: "var(--surface)", color: "var(--text)" }}
    >
      <g fill="currentColor">
        {qr.data.flatMap((row, y) => row.map((dark, x) => (dark ? <rect key={`${x}-${y}`} x={x} y={y} width={1} height={1} /> : null)))}
      </g>
    </svg>
  );
}
