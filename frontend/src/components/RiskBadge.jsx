import { ShieldAlert, ShieldCheck, AlertTriangle } from "lucide-react";

const STYLES = {
  SAFE: {
    bg: "bg-[#16A34A]/10 text-[#16A34A] border-[#16A34A]/30",
    Icon: ShieldCheck,
  },
  SUSPICIOUS: {
    bg: "bg-[#F59E0B]/15 text-[#B45309] border-[#F59E0B]/40",
    Icon: AlertTriangle,
  },
  MALICIOUS: {
    bg: "bg-[#DC2626]/10 text-[#DC2626] border-[#DC2626]/30",
    Icon: ShieldAlert,
  },
};

export default function RiskBadge({ classification, size = "sm" }) {
  const key = (classification || "SAFE").toUpperCase();
  const cfg = STYLES[key] || STYLES.SAFE;
  const Icon = cfg.Icon;
  const padding = size === "lg" ? "px-3.5 py-1.5 text-sm" : "px-2.5 py-0.5 text-xs";

  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border font-semibold tracking-wide ${cfg.bg} ${padding}`}
    >
      <Icon className={size === "lg" ? "h-4 w-4" : "h-3.5 w-3.5"} />
      {key}
    </span>
  );
}
