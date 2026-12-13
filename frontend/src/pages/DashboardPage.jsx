import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Bell,
  CheckCircle2,
  Flame,
  Globe2,
  Link2,
  MailCheck,
  ScanSearch,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import apiClient from "../api/client";
import GlassCard from "../components/GlassCard";
import Layout from "../components/Layout";
import RiskBadge from "../components/RiskBadge";

const DIST_COLORS = {
  SAFE: "#16A34A",
  SUSPICIOUS: "#F59E0B",
  MALICIOUS: "#DC2626",
};

const TOOLTIP_STYLE = {
  backgroundColor: "#FFFFFF",
  borderColor: "#DCE6F5",
  borderRadius: "10px",
  fontSize: "12px",
  color: "#142B4A",
  boxShadow: "0 8px 20px rgba(16,42,86,0.12)",
};

export default function DashboardPage() {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  const fetchStats = async () => {
    try {
      const res = await apiClient.get("/api/dashboard/stats");
      setData(res.data);
      setError("");
    } catch (err) {
      setError(err.response?.data?.detail || "Failed to load dashboard telemetry.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchStats();
  }, []);

  const handleAcknowledge = async (alertId) => {
    try {
      await apiClient.post(`/api/dashboard/alerts/${alertId}/acknowledge`);
      await fetchStats();
    } catch {
      // ignore
    }
  };

  const summary = data?.summary || {};
  const trends = data?.threat_trends || [];
  const distribution = (data?.risk_distribution || []).filter((d) => d.value > 0);
  const scoreBuckets = data?.score_buckets || [];
  const topIndicators = data?.top_indicators || [];
  const recentScans = data?.recent_scans || [];
  const recentAlerts = data?.recent_alerts || [];

  return (
    <Layout
      title="Threat Intelligence Overview"
      subtitle="Real-time SOC metrics computed directly from persisted email investigations"
    >
      {loading ? (
        <div className="flex h-64 items-center justify-center">
          <div className="h-9 w-9 animate-spin rounded-full border-2 border-[#2563EB] border-t-transparent" />
        </div>
      ) : error ? (
        <GlassCard className="p-6 text-sm text-[#DC2626]">{error}</GlassCard>
      ) : (
        <div className="space-y-6">
          {/* Primary KPI Grid */}
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-5">
            <GlassCard hover className="p-5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-[#475569]">Total Scanned</span>
                <div className="rounded-lg bg-[#EAF2FF] p-2">
                  <MailCheck className="h-4 w-4 text-[#2563EB]" />
                </div>
              </div>
              <div className="mt-2 font-mono text-2xl font-bold text-[#142B4A]">
                {summary.total_scans ?? 0}
              </div>
              <div className="mt-1 text-[11px] text-[#475569]">
                Avg Risk:{" "}
                <span className="font-semibold text-[#2563EB]">
                  {summary.avg_threat_score ?? 0}/100
                </span>
              </div>
            </GlassCard>

            <GlassCard hover className="p-5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-[#475569]">Safe Emails</span>
                <div className="rounded-lg bg-[#16A34A]/10 p-2">
                  <ShieldCheck className="h-4 w-4 text-[#16A34A]" />
                </div>
              </div>
              <div className="mt-2 font-mono text-2xl font-bold text-[#16A34A]">
                {summary.safe_count ?? 0}
              </div>
              <div className="mt-1 text-[11px] text-[#475569]">Score 0–29</div>
            </GlassCard>

            <GlassCard hover className="p-5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-[#475569]">Suspicious</span>
                <div className="rounded-lg bg-[#F59E0B]/15 p-2">
                  <AlertTriangle className="h-4 w-4 text-[#F59E0B]" />
                </div>
              </div>
              <div className="mt-2 font-mono text-2xl font-bold text-[#D97706]">
                {summary.suspicious_count ?? 0}
              </div>
              <div className="mt-1 text-[11px] text-[#475569]">Score 30–64</div>
            </GlassCard>

            <GlassCard hover className="p-5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-[#475569]">Malicious</span>
                <div className="rounded-lg bg-[#DC2626]/10 p-2">
                  <ShieldAlert className="h-4 w-4 text-[#DC2626]" />
                </div>
              </div>
              <div className="mt-2 font-mono text-2xl font-bold text-[#DC2626]">
                {summary.malicious_count ?? 0}
              </div>
              <div className="mt-1 text-[11px] text-[#475569]">Score 65–100</div>
            </GlassCard>

            <GlassCard hover className="p-5">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-[#475569]">High-Risk (&ge;70)</span>
                <div className="rounded-lg bg-[#102A56]/10 p-2">
                  <Flame className="h-4 w-4 text-[#102A56]" />
                </div>
              </div>
              <div className="mt-2 font-mono text-2xl font-bold text-[#142B4A]">
                {summary.high_risk_count ?? 0}
              </div>
              <div className="mt-1 flex items-center gap-3 text-[11px] text-[#475569]">
                <span className="inline-flex items-center gap-1">
                  <Link2 className="h-3 w-3 text-[#2563EB]" /> {summary.suspicious_urls ?? 0} URLs
                </span>
                <span className="inline-flex items-center gap-1">
                  <Globe2 className="h-3 w-3 text-[#2563EB]" /> {summary.public_ips_detected ?? 0} IPs
                </span>
              </div>
            </GlassCard>
          </div>

          {summary.total_scans === 0 ? (
            <GlassCard className="flex flex-col items-center justify-center p-10 text-center">
              <div className="mb-3 flex h-12 w-12 items-center justify-center rounded-2xl border border-[#DCE6F5] bg-[#EAF2FF]">
                <ScanSearch className="h-6 w-6 text-[#2563EB]" />
              </div>
              <h2 className="text-base font-bold text-[#142B4A]">No Email Scans Recorded Yet</h2>
              <p className="mt-1 max-w-md text-xs text-[#475569]">
                All dashboard metrics, trend graphs, alerts, and GeoIP markers are calculated strictly from your real database investigations. Scan an email or upload a .eml file to begin.
              </p>
              <Link
                to="/scanner"
                className="mt-5 inline-flex items-center gap-2 rounded-lg bg-[#2563EB] px-4 py-2.5 text-xs font-semibold text-white shadow-md shadow-blue-600/20 hover:bg-[#1D4ED8]"
              >
                Launch Email Scanner <ArrowRight className="h-4 w-4" />
              </Link>
            </GlassCard>
          ) : (
            <>
              {/* Charts Row */}
              <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
                <GlassCard className="p-5 lg:col-span-2">
                  <div className="mb-4 flex items-center justify-between">
                    <div>
                      <h2 className="text-sm font-bold text-[#142B4A]">Email Threat Trends</h2>
                      <p className="text-xs text-[#475569]">Daily scan volume by verdict</p>
                    </div>
                    <Activity className="h-4 w-4 text-[#2563EB]" />
                  </div>
                  <div className="h-64 w-full">
                    <ResponsiveContainer width="100%" height="100%">
                      <AreaChart data={trends}>
                        <defs>
                          <linearGradient id="gradSafe" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="5%" stopColor="#16A34A" stopOpacity={0.28} />
                            <stop offset="95%" stopColor="#16A34A" stopOpacity={0} />
                          </linearGradient>
                          <linearGradient id="gradSusp" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="5%" stopColor="#F59E0B" stopOpacity={0.28} />
                            <stop offset="95%" stopColor="#F59E0B" stopOpacity={0} />
                          </linearGradient>
                          <linearGradient id="gradMal" x1="0" y1="0" x2="0" y2="1">
                            <stop offset="5%" stopColor="#DC2626" stopOpacity={0.3} />
                            <stop offset="95%" stopColor="#DC2626" stopOpacity={0} />
                          </linearGradient>
                        </defs>
                        <CartesianGrid strokeDasharray="3 3" stroke="#DCE6F5" />
                        <XAxis dataKey="date" stroke="#475569" fontSize={11} />
                        <YAxis allowDecimals={false} stroke="#475569" fontSize={11} />
                        <Tooltip contentStyle={TOOLTIP_STYLE} />
                        <Area
                          type="monotone"
                          dataKey="safe"
                          name="Safe"
                          stroke="#16A34A"
                          fill="url(#gradSafe)"
                          strokeWidth={2}
                        />
                        <Area
                          type="monotone"
                          dataKey="suspicious"
                          name="Suspicious"
                          stroke="#F59E0B"
                          fill="url(#gradSusp)"
                          strokeWidth={2}
                        />
                        <Area
                          type="monotone"
                          dataKey="malicious"
                          name="Malicious"
                          stroke="#DC2626"
                          fill="url(#gradMal)"
                          strokeWidth={2}
                        />
                      </AreaChart>
                    </ResponsiveContainer>
                  </div>
                </GlassCard>

                <GlassCard className="p-5">
                  <h2 className="text-sm font-bold text-[#142B4A]">Risk Distribution</h2>
                  <p className="mb-3 text-xs text-[#475569]">Classification breakdown</p>
                  <div className="h-52 w-full">
                    <ResponsiveContainer width="100%" height="100%">
                      <PieChart>
                        <Pie
                          data={distribution}
                          dataKey="value"
                          nameKey="name"
                          cx="50%"
                          cy="50%"
                          innerRadius={52}
                          outerRadius={78}
                          paddingAngle={3}
                        >
                          {distribution.map((entry) => (
                            <Cell
                              key={entry.name}
                              fill={DIST_COLORS[entry.name] || "#2563EB"}
                            />
                          ))}
                        </Pie>
                        <Tooltip contentStyle={TOOLTIP_STYLE} />
                      </PieChart>
                    </ResponsiveContainer>
                  </div>
                  <div className="flex justify-center gap-4 text-xs font-medium">
                    {["SAFE", "SUSPICIOUS", "MALICIOUS"].map((lbl) => (
                      <div key={lbl} className="flex items-center gap-1.5 text-[#142B4A]">
                        <span
                          className="h-2.5 w-2.5 rounded-full"
                          style={{ backgroundColor: DIST_COLORS[lbl] }}
                        />
                        {lbl}
                      </div>
                    ))}
                  </div>
                </GlassCard>
              </div>

              {/* Score Buckets & Top Indicators */}
              <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
                <GlassCard className="p-5">
                  <h2 className="text-sm font-bold text-[#142B4A]">Threat Score Histogram</h2>
                  <p className="mb-3 text-xs text-[#475569]">Distribution across 0–100 severity tiers</p>
                  <div className="h-52 w-full">
                    <ResponsiveContainer width="100%" height="100%">
                      <BarChart data={scoreBuckets}>
                        <CartesianGrid strokeDasharray="3 3" stroke="#DCE6F5" />
                        <XAxis dataKey="range" stroke="#475569" fontSize={10} />
                        <YAxis allowDecimals={false} stroke="#475569" fontSize={11} />
                        <Tooltip contentStyle={TOOLTIP_STYLE} />
                        <Bar dataKey="count" name="Emails" fill="#2563EB" radius={[6, 6, 0, 0]} />
                      </BarChart>
                    </ResponsiveContainer>
                  </div>
                </GlassCard>

                <GlassCard className="p-5">
                  <h2 className="text-sm font-bold text-[#142B4A]">Top Threat Indicators</h2>
                  <p className="mb-3 text-xs text-[#475569]">Most frequent detection rules triggered</p>
                  {topIndicators.length === 0 ? (
                    <p className="py-12 text-center text-xs text-[#475569]">
                      No threat indicators triggered across scanned emails.
                    </p>
                  ) : (
                    <div className="space-y-3">
                      {topIndicators.map((item) => {
                        const pct = Math.min(
                          100,
                          Math.round((item.count / Math.max(1, summary.total_scans)) * 100)
                        );
                        return (
                          <div key={item.indicator}>
                            <div className="mb-1 flex justify-between text-xs">
                              <span className="truncate pr-2 font-medium text-[#142B4A]">
                                {item.indicator}
                              </span>
                              <span className="font-mono font-semibold text-[#2563EB]">
                                {item.count}
                              </span>
                            </div>
                            <div className="h-2 overflow-hidden rounded-full bg-[#EAF2FF]">
                              <div
                                className="h-full rounded-full bg-[#2563EB]"
                                style={{ width: `${pct}%` }}
                              />
                            </div>
                          </div>
                        );
                      })}
                    </div>
                  )}
                </GlassCard>
              </div>
            </>
          )}

          {/* Recent Alerts & Recent Scans */}
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <GlassCard className="p-5">
              <div className="mb-4 flex items-center justify-between">
                <div className="flex items-center gap-2">
                  <Bell className="h-4 w-4 text-[#DC2626]" />
                  <h2 className="text-sm font-bold text-[#142B4A]">Recent Security Alerts</h2>
                </div>
                <span className="rounded-full bg-[#DC2626]/10 px-2.5 py-0.5 text-[11px] font-semibold text-[#DC2626]">
                  {summary.unacknowledged_alerts ?? 0} Active
                </span>
              </div>
              {recentAlerts.length === 0 ? (
                <p className="py-8 text-center text-xs text-[#475569]">
                  No suspicious or malicious security alerts recorded.
                </p>
              ) : (
                <div className="space-y-2.5">
                  {recentAlerts.slice(0, 5).map((alert) => (
                    <div
                      key={alert.id}
                      className="flex items-start justify-between gap-3 rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] p-3"
                    >
                      <div className="min-w-0">
                        <div className="flex items-center gap-2">
                          <span
                            className={`rounded px-1.5 py-0.5 text-[10px] font-bold ${
                              alert.severity === "CRITICAL" || alert.severity === "HIGH"
                                ? "bg-[#DC2626]/10 text-[#DC2626]"
                                : "bg-[#F59E0B]/15 text-[#B45309]"
                            }`}
                          >
                            {alert.severity}
                          </span>
                          <Link
                            to={`/forensics/${alert.investigation_id}`}
                            className="font-mono text-[11px] font-semibold text-[#2563EB] hover:underline"
                          >
                            {alert.investigation_id}
                          </Link>
                        </div>
                        <p className="mt-1 truncate text-xs font-semibold text-[#142B4A]">
                          {alert.title}
                        </p>
                        <p className="mt-0.5 text-[11px] text-[#475569]">{alert.description}</p>
                      </div>
                      {alert.is_acknowledged ? (
                        <span className="inline-flex shrink-0 items-center gap-1 text-[11px] font-semibold text-[#16A34A]">
                          <CheckCircle2 className="h-3.5 w-3.5" /> Ack
                        </span>
                      ) : (
                        <button
                          onClick={() => handleAcknowledge(alert.id)}
                          className="shrink-0 rounded-md border border-[#2563EB]/30 bg-white px-2.5 py-1 text-[11px] font-semibold text-[#2563EB] transition hover:bg-[#2563EB] hover:text-white"
                        >
                          Acknowledge
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </GlassCard>

            <GlassCard className="p-5">
              <div className="mb-4 flex items-center justify-between">
                <h2 className="text-sm font-bold text-[#142B4A]">Recent Scan Activity</h2>
                <Link to="/forensics" className="text-xs font-semibold text-[#2563EB] hover:underline">
                  View All Cases
                </Link>
              </div>
              {recentScans.length === 0 ? (
                <p className="py-8 text-center text-xs text-[#475569]">
                  Recent scans will appear here once emails are analyzed.
                </p>
              ) : (
                <div className="space-y-2">
                  {recentScans.slice(0, 6).map((scan) => (
                    <Link
                      key={scan.id}
                      to={`/scans/${scan.id}`}
                      className="flex items-center justify-between gap-3 rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] px-3.5 py-2.5 transition hover:border-[#2563EB]/40 hover:bg-white"
                    >
                      <div className="min-w-0">
                        <div className="truncate text-xs font-semibold text-[#142B4A]">
                          {scan.subject || "(No subject)"}
                        </div>
                        <div className="mt-0.5 flex items-center gap-2 text-[11px] text-[#475569]">
                          <span className="font-mono font-medium text-[#2563EB]">
                            {scan.investigation_id}
                          </span>
                          <span>•</span>
                          <span className="truncate">{scan.sender_email || "Unknown sender"}</span>
                        </div>
                      </div>
                      <div className="flex shrink-0 items-center gap-2.5">
                        <span className="font-mono text-xs font-bold text-[#142B4A]">
                          {scan.threat_score}
                        </span>
                        <RiskBadge classification={scan.classification} />
                      </div>
                    </Link>
                  ))}
                </div>
              )}
            </GlassCard>
          </div>
        </div>
      )}
    </Layout>
  );
}
