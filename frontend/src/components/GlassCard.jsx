export default function GlassCard({ children, className = "", hover = false }) {
  return (
    <div
      className={`glass-panel rounded-xl ${hover ? "glass-panel-hover" : ""} ${className}`}
    >
      {children}
    </div>
  );
}
