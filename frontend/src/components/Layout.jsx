import { useState } from "react";
import { NavLink, useNavigate } from "react-router-dom";
import {
  Activity,
  FileSearch,
  Globe2,
  LogOut,
  Menu,
  ScanSearch,
  Shield,
  UserCircle,
  X,
} from "lucide-react";
import { useAuth } from "../context/AuthContext";

const NAV_ITEMS = [
  { to: "/", label: "Threat Dashboard", icon: Activity, end: true },
  { to: "/scanner", label: "Email Scanner", icon: ScanSearch },
  { to: "/geolocation", label: "GeoIP Intelligence", icon: Globe2 },
  { to: "/forensics", label: "Forensic Vault", icon: FileSearch },
  { to: "/profile", label: "Analyst Profile", icon: UserCircle },
];

export default function Layout({ children, title, subtitle }) {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [mobileOpen, setMobileOpen] = useState(false);

  const handleLogout = () => {
    logout();
    navigate("/login");
  };

  const SidebarContent = () => (
    <div className="flex h-full flex-col justify-between p-4">
      <div>
        <div className="mb-7 flex items-center gap-3 px-2 pt-1">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-[#2563EB] shadow-md shadow-blue-950/40">
            <Shield className="h-5 w-5 text-white" />
          </div>
          <div>
            <div className="text-sm font-bold tracking-wider text-white">SENTINELMAIL</div>
            <div className="text-[11px] font-medium text-blue-200/80">SOC THREAT INTEL</div>
          </div>
        </div>

        <nav className="space-y-1.5">
          {NAV_ITEMS.map(({ to, label, icon: Icon, end }) => (
            <NavLink
              key={to}
              to={to}
              end={end}
              onClick={() => setMobileOpen(false)}
              className={({ isActive }) =>
                `flex items-center gap-3 rounded-lg px-3.5 py-2.5 text-sm font-medium transition-all ${
                  isActive
                    ? "bg-[#2563EB] text-white shadow-sm shadow-blue-950/30"
                    : "text-blue-100/80 hover:bg-white/10 hover:text-white"
                }`
              }
            >
              <Icon className="h-4 w-4 shrink-0" />
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>
      </div>

      <div className="space-y-3 border-t border-white/15 pt-4">
        <div className="rounded-lg border border-white/10 bg-white/5 px-3 py-2.5">
          <div className="truncate text-xs font-semibold text-white">
            {user?.full_name || "Analyst"}
          </div>
          <div className="truncate text-[11px] text-blue-200/80">{user?.email}</div>
          <div className="mt-1.5 inline-block rounded bg-blue-400/20 px-2 py-0.5 text-[10px] font-semibold text-blue-100">
            {user?.role || "SOC Analyst"}
          </div>
        </div>

        <button
          onClick={handleLogout}
          className="flex w-full items-center justify-center gap-2 rounded-lg border border-white/20 bg-white/5 px-3 py-2 text-xs font-medium text-blue-100 transition hover:border-red-300/50 hover:bg-red-500/20 hover:text-white"
        >
          <LogOut className="h-3.5 w-3.5" />
          Sign Out
        </button>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-[#EAF2FF] text-[#475569]">
      {/* Desktop Sidebar */}
      <aside className="hidden w-64 shrink-0 bg-[#102A56] shadow-xl lg:block">
        <div className="sticky top-0 h-screen">
          <SidebarContent />
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-[#102A56]/50 backdrop-blur-sm"
            onClick={() => setMobileOpen(false)}
          />
          <aside className="relative z-10 w-64 bg-[#102A56] shadow-2xl">
            <button
              onClick={() => setMobileOpen(false)}
              className="absolute right-3 top-3 rounded-lg p-1.5 text-blue-100 hover:bg-white/10 hover:text-white"
              aria-label="Close navigation"
            >
              <X className="h-5 w-5" />
            </button>
            <SidebarContent />
          </aside>
        </div>
      )}

      {/* Main Content */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 border-b border-[#DCE6F5] bg-white/95 backdrop-blur-md">
          <div className="mx-auto flex max-w-7xl items-center justify-between px-4 py-3.5 sm:px-6 lg:px-8">
            <div className="flex items-center gap-3">
              <button
                onClick={() => setMobileOpen(true)}
                className="rounded-lg border border-[#DCE6F5] bg-[#EAF2FF] p-2 text-[#142B4A] hover:bg-blue-100 lg:hidden"
                aria-label="Open navigation"
              >
                <Menu className="h-5 w-5" />
              </button>
              <div>
                <h1 className="text-lg font-bold tracking-tight text-[#142B4A] sm:text-xl">
                  {title}
                </h1>
                {subtitle && <p className="text-xs text-[#475569]">{subtitle}</p>}
              </div>
            </div>

            <div className="hidden items-center gap-2 sm:flex">
              <span className="inline-flex items-center gap-1.5 rounded-full border border-[#16A34A]/25 bg-[#16A34A]/10 px-3 py-1 text-[11px] font-semibold text-[#16A34A]">
                <span className="h-2 w-2 rounded-full bg-[#16A34A]" />
                Detection Engine Active
              </span>
            </div>
          </div>
        </header>

        <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-6 sm:px-6 lg:px-8">
          {children}
        </main>
      </div>
    </div>
  );
}
