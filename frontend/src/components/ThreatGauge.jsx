export default function ThreatGauge({ score = 0, classification = "SAFE" }) {
  const clamped = Math.max(0, Math.min(100, Number(score) || 0));
  const radius = 54;
  const circumference = 2 * Math.PI * radius;
  const strokeDashoffset = circumference - (clamped / 100) * circumference;

  const color =
    classification === "MALICIOUS"
      ? "#DC2626"
      : classification === "SUSPICIOUS"
      ? "#F59E0B"
      : "#16A34A";

  return (
    <div className="relative flex flex-col items-center justify-center">
      <svg className="h-36 w-36 -rotate-90 transform" viewBox="0 0 128 128">
        <circle
          cx="64"
          cy="64"
          r={radius}
          fill="none"
          stroke="#DCE6F5"
          strokeWidth="10"
        />
        <circle
          cx="64"
          cy="64"
          r={radius}
          fill="none"
          stroke={color}
          strokeWidth="10"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={strokeDashoffset}
          style={{
            transition: "stroke-dashoffset 0.7s ease-out, stroke 0.3s ease",
          }}
        />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="font-mono text-3xl font-bold text-[#142B4A]">{clamped}</span>
        <span className="text-[11px] font-semibold uppercase tracking-widest text-[#475569]">
          / 100 Risk
        </span>
      </div>
    </div>
  );
}
