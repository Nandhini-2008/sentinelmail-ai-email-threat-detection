import { useMemo, useState } from "react";
import { Maximize2, Minus, Plus, RotateCcw, MapPin } from "lucide-react";

const LANDMASS_PATHS = [
  // North America
  "M 85,78 L 155,62 L 220,55 L 285,68 L 305,95 L 270,115 L 290,138 L 265,165 L 245,190 L 218,215 L 202,240 L 185,228 L 165,205 L 145,180 L 122,155 L 105,125 L 72,110 Z",
  // Greenland
  "M 315,32 L 372,26 L 392,52 L 365,78 L 325,74 L 308,52 Z",
  // South America
  "M 238,242 L 275,245 L 315,270 L 348,302 L 332,348 L 302,388 L 282,428 L 265,442 L 252,410 L 248,358 L 235,308 L 224,272 Z",
  // Europe
  "M 455,95 L 495,78 L 545,68 L 585,75 L 598,108 L 568,132 L 540,145 L 512,148 L 485,152 L 462,140 L 452,118 Z",
  // UK & Ireland
  "M 442,102 L 454,96 L 458,115 L 444,118 Z",
  // Africa
  "M 455,162 L 515,158 L 568,168 L 605,202 L 622,235 L 595,280 L 575,335 L 548,382 L 518,386 L 502,340 L 488,288 L 452,245 L 442,202 Z",
  // Madagascar
  "M 605,318 L 618,312 L 616,352 L 602,354 Z",
  // Asia & Middle East
  "M 575,138 L 615,112 L 665,75 L 745,62 L 845,68 L 915,82 L 892,122 L 855,148 L 832,185 L 802,218 L 762,228 L 728,255 L 705,242 L 675,212 L 645,215 L 618,195 L 582,170 Z",
  // Japan
  "M 862,135 L 878,125 L 882,155 L 866,162 Z",
  // Maritime SE Asia
  "M 762,255 L 795,252 L 818,272 L 792,285 L 760,275 Z",
  // Australia
  "M 805,318 L 868,312 L 908,342 L 902,392 L 858,408 L 812,385 L 795,350 Z",
  // New Zealand
  "M 932,398 L 948,385 L 952,415 L 935,425 Z",
];

function projectPoint(lat, lon) {
  const x = ((lon + 180) / 360) * 1000;
  const y = ((90 - lat) / 180) * 500;
  return { x, y };
}

function markerColor(classification) {
  if (classification === "MALICIOUS") return "#DC2626";
  if (classification === "SUSPICIOUS") return "#F59E0B";
  if (classification === "SAFE") return "#16A34A";
  return "#2563EB";
}

export default function GeoWorldMap({ markers = [], selectedId = null, onSelect }) {
  const [zoom, setZoom] = useState(1);
  const [pan, setPan] = useState({ x: 0, y: 0 });
  const [dragging, setDragging] = useState(false);
  const [dragStart, setDragStart] = useState({ x: 0, y: 0 });
  const [hovered, setHovered] = useState(null);

  const projectedMarkers = useMemo(() => {
    return markers
      .filter((m) => typeof m.latitude === "number" && typeof m.longitude === "number")
      .map((m) => ({
        ...m,
        ...projectPoint(m.latitude, m.longitude),
        color: markerColor(m.classification),
      }));
  }, [markers]);

  const handleZoomIn = () => setZoom((z) => Math.min(4, +(z + 0.5).toFixed(2)));
  const handleZoomOut = () => setZoom((z) => Math.max(1, +(z - 0.5).toFixed(2)));
  const handleReset = () => {
    setZoom(1);
    setPan({ x: 0, y: 0 });
  };

  const handleMouseDown = (e) => {
    setDragging(true);
    setDragStart({ x: e.clientX - pan.x, y: e.clientY - pan.y });
  };

  const handleMouseMove = (e) => {
    if (!dragging) return;
    const maxOffset = (zoom - 1) * 320;
    const nx = Math.max(-maxOffset, Math.min(maxOffset, e.clientX - dragStart.x));
    const ny = Math.max(-maxOffset / 2, Math.min(maxOffset / 2, e.clientY - dragStart.y));
    setPan({ x: nx, y: ny });
  };

  const handleMouseUp = () => setDragging(false);

  const activeMarker =
    hovered || projectedMarkers.find((m) => m.id === selectedId) || projectedMarkers[0] || null;

  return (
    <div className="relative overflow-hidden rounded-xl border border-[#DCE6F5] bg-[#EAF2FF]">
      {/* Controls */}
      <div className="absolute right-3 top-3 z-20 flex items-center gap-1 rounded-lg border border-[#DCE6F5] bg-white/95 p-1 shadow-sm backdrop-blur">
        <button
          type="button"
          onClick={handleZoomIn}
          className="rounded p-1.5 text-[#142B4A] hover:bg-[#EAF2FF] hover:text-[#2563EB]"
          title="Zoom in"
        >
          <Plus className="h-4 w-4" />
        </button>
        <button
          type="button"
          onClick={handleZoomOut}
          className="rounded p-1.5 text-[#142B4A] hover:bg-[#EAF2FF] hover:text-[#2563EB]"
          title="Zoom out"
        >
          <Minus className="h-4 w-4" />
        </button>
        <button
          type="button"
          onClick={handleReset}
          className="rounded p-1.5 text-[#142B4A] hover:bg-[#EAF2FF] hover:text-[#2563EB]"
          title="Reset map view"
        >
          <RotateCcw className="h-4 w-4" />
        </button>
      </div>

      {/* Legend */}
      <div className="absolute left-3 top-3 z-20 flex flex-wrap items-center gap-3 rounded-lg border border-[#DCE6F5] bg-white/95 px-3 py-1.5 text-[11px] font-semibold shadow-sm backdrop-blur">
        <span className="flex items-center gap-1.5 text-[#DC2626]">
          <span className="h-2.5 w-2.5 rounded-full bg-[#DC2626]" /> Malicious
        </span>
        <span className="flex items-center gap-1.5 text-[#B45309]">
          <span className="h-2.5 w-2.5 rounded-full bg-[#F59E0B]" /> Suspicious
        </span>
        <span className="flex items-center gap-1.5 text-[#16A34A]">
          <span className="h-2.5 w-2.5 rounded-full bg-[#16A34A]" /> Safe
        </span>
        <span className="flex items-center gap-1.5 text-[#2563EB]">
          <span className="h-2.5 w-2.5 rounded-full bg-[#2563EB]" /> Lookup
        </span>
      </div>

      {/* Map Canvas */}
      <div
        className={`relative h-[340px] w-full select-none sm:h-[400px] ${
          dragging ? "cursor-grabbing" : "cursor-grab"
        }`}
        onMouseDown={handleMouseDown}
        onMouseMove={handleMouseMove}
        onMouseUp={handleMouseUp}
        onMouseLeave={handleMouseUp}
      >
        <svg
          viewBox="0 0 1000 500"
          className="h-full w-full"
          style={{
            transform: `translate(${pan.x}px, ${pan.y}px) scale(${zoom})`,
            transformOrigin: "center center",
            transition: dragging ? "none" : "transform 0.2s ease-out",
          }}
        >
          <defs>
            <radialGradient id="oceanLight" cx="50%" cy="45%" r="65%">
              <stop offset="0%" stopColor="#F5F9FF" />
              <stop offset="100%" stopColor="#DCE9FD" />
            </radialGradient>
          </defs>

          <rect x="0" y="0" width="1000" height="500" fill="url(#oceanLight)" />

          {/* Graticule grid */}
          {[-120, -60, 0, 60, 120].map((lon) => {
            const x = ((lon + 180) / 360) * 1000;
            return (
              <line
                key={`lon-${lon}`}
                x1={x}
                y1={0}
                x2={x}
                y2={500}
                stroke="rgba(37, 99, 235, 0.12)"
                strokeWidth="0.7"
                strokeDasharray="3 4"
              />
            );
          })}
          {[-60, -30, 0, 30, 60].map((lat) => {
            const y = ((90 - lat) / 180) * 500;
            return (
              <line
                key={`lat-${lat}`}
                x1={0}
                y1={y}
                x2={1000}
                y2={y}
                stroke="rgba(37, 99, 235, 0.12)"
                strokeWidth="0.7"
                strokeDasharray="3 4"
              />
            );
          })}

          {/* Continents */}
          {LANDMASS_PATHS.map((d, idx) => (
            <path
              key={idx}
              d={d}
              fill="#C7DBFA"
              stroke="#6B98DC"
              strokeWidth="1.2"
              strokeLinejoin="round"
            />
          ))}

          {/* Markers */}
          {projectedMarkers.map((m, idx) => {
            const isSelected = selectedId === m.id || hovered?.id === m.id;
            return (
              <g
                key={`${m.ip_address}-${m.id ?? idx}`}
                className="cursor-pointer"
                onMouseEnter={() => setHovered(m)}
                onMouseLeave={() => setHovered(null)}
                onClick={(e) => {
                  e.stopPropagation();
                  onSelect?.(m);
                }}
              >
                <circle
                  cx={m.x}
                  cy={m.y}
                  r={isSelected ? 14 / zoom : 10 / zoom}
                  fill={m.color}
                  fillOpacity="0.22"
                >
                  <animate
                    attributeName="r"
                    values={`${7 / zoom};${15 / zoom};${7 / zoom}`}
                    dur="2.4s"
                    repeatCount="indefinite"
                  />
                </circle>
                <circle
                  cx={m.x}
                  cy={m.y}
                  r={isSelected ? 6 / zoom : 4.5 / zoom}
                  fill={m.color}
                  stroke="#FFFFFF"
                  strokeWidth={1.5 / zoom}
                />
              </g>
            );
          })}
        </svg>

        {projectedMarkers.length === 0 && (
          <div className="pointer-events-none absolute inset-0 flex items-center justify-center">
            <div className="rounded-lg border border-[#DCE6F5] bg-white/95 px-4 py-2.5 text-center text-xs text-[#475569] shadow-sm backdrop-blur">
              <Maximize2 className="mx-auto mb-1 h-4 w-4 text-[#2563EB]" />
              No GeoIP-resolved public IP coordinates yet. Scan an email with public headers or run a manual IP lookup.
            </div>
          </div>
        )}
      </div>

      {/* Bottom Selected / Hovered Inspection Bar */}
      {activeMarker && (
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-[#DCE6F5] bg-white px-4 py-2.5 text-xs">
          <div className="flex items-center gap-2.5">
            <MapPin className="h-4 w-4 text-[#2563EB]" />
            <span className="font-mono font-semibold text-[#142B4A]">{activeMarker.ip_address}</span>
            <span className="text-[#475569]">
              {[activeMarker.city, activeMarker.region, activeMarker.country]
                .filter(Boolean)
                .join(", ") || "Location Not Available"}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-4 text-[#475569]">
            <span>
              Approx. Coords:{" "}
              <strong className="font-mono text-[#142B4A]">
                {activeMarker.latitude.toFixed(3)}, {activeMarker.longitude.toFixed(3)}
              </strong>
            </span>
            {activeMarker.isp && (
              <span>
                ISP: <strong className="text-[#142B4A]">{activeMarker.isp}</strong>
              </span>
            )}
            {activeMarker.investigation_id && (
              <span className="font-mono font-semibold text-[#2563EB]">
                {activeMarker.investigation_id}
              </span>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
