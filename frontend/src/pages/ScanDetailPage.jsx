import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  Download,
  FileSearch,
  Globe2,
  Info,
  Link2,
  Mail,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import apiClient from "../api/client";
import GlassCard from "../components/GlassCard";
import Layout from "../components/Layout";
import RiskBadge from "../components/RiskBadge";
import ThreatGauge from "../components/ThreatGauge";

function AuthPill({ label, value }) {
  const v = (value || "unknown").toLowerCase();
  const style =
    v === "pass"
      ? "border-[#16A34A]/30 bg-[#16A34A]/10 text-[#16A34A]"
      : v === "fail"
      ? "border-[#DC2626]/30 bg-[#DC2626]/10 text-[#DC2626]"
      : v === "softfail"
      ? "border-[#F59E0B]/40 bg-[#F59E0B]/15 text-[#B45309]"
      : "border-[#DCE6F5] bg-[#F8FAFF] text-[#475569]";

  return (
    <div className={`rounded-lg border px-3 py-2 text-xs ${style}`}>
      <div className="text-[10px] font-semibold uppercase tracking-wider opacity-75">{label}</div>
      <div className="mt-0.5 font-mono font-bold uppercase">{v}</div>
    </div>
  );
}

export default function ScanDetailPage() {
  const { scanId } = useParams();
  const [scan, setScan] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [tab, setTab] = useState("headers");
  const [downloading, setDownloading] = useState(false);

  useEffect(() => {
    setLoading(true);
    apiClient
      .get(`/api/scans/${scanId}`)
      .then((res) => {
        setScan(res.data);
        setError("");
      })
      .catch((err) => setError(err.response?.data?.detail || "Scan record not found."))
      .finally(() => setLoading(false));
  }, [scanId]);

  const handleDownloadPdf = async () => {
    if (!scan) return;
    setDownloading(true);
    try {
      const res = await apiClient.get(`/api/forensics/${scan.investigation_id}/pdf`, {
        responseType: "blob",
      });
      const url = window.URL.createObjectURL(new Blob([res.data], { type: "application/pdf" }));
      const a = document.createElement("a");
      a.href = url;
      a.download = `${scan.investigation_id}_forensic_report.pdf`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      window.URL.revokeObjectURL(url);
    } finally {
      setDownloading(false);
    }
  };

  return (
    <Layout
      title="Threat Analysis Result"
      subtitle={scan ? `Investigation ${scan.investigation_id}` : "Loading scan telemetry..."}
    >
      {loading ? (
        <div className="flex h-64 items-center justify-center">
          <div className="h-9 w-9 animate-spin rounded-full border-2 border-[#2563EB] border-t-transparent" />
        </div>
      ) : error ? (
        <GlassCard className="p-6 text-sm text-[#DC2626]">{error}</GlassCard>
      ) : (
        <div className="space-y-6">
          {/* Top Action Bar */}
          <div className="flex flex-wrap items-center justify-between gap-3">
            <Link
              to="/scanner"
              className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#475569] hover:text-[#2563EB]"
            >
              <ArrowLeft className="h-4 w-4" /> Back to Email Scanner
            </Link>
            <div className="flex flex-wrap items-center gap-2.5">
              <Link
                to={`/forensics/${scan.investigation_id}`}
                className="inline-flex items-center gap-1.5 rounded-lg border border-[#DCE6F5] bg-white px-3.5 py-2 text-xs font-semibold text-[#142B4A] hover:border-[#2563EB] hover:text-[#2563EB]"
              >
                <FileSearch className="h-3.5 w-3.5" /> Open Forensic Dossier
              </Link>
              <button
                onClick={handleDownloadPdf}
                disabled={downloading}
                className="inline-flex items-center gap-1.5 rounded-lg bg-[#2563EB] px-3.5 py-2 text-xs font-semibold text-white shadow-md shadow-blue-600/20 hover:bg-[#1D4ED8] disabled:opacity-50"
              >
                <Download className="h-3.5 w-3.5" />
                {downloading ? "Generating PDF..." : "Download PDF Report"}
              </button>
            </div>
          </div>

          {/* Score & Metadata Summary */}
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
            <GlassCard className="flex flex-col items-center justify-center p-6 text-center">
              <ThreatGauge score={scan.threat_score} classification={scan.classification} />
              <div className="mt-3">
                <RiskBadge classification={scan.classification} size="lg" />
              </div>
              <div className="mt-4 grid w-full grid-cols-2 gap-2 border-t border-[#DCE6F5] pt-4 text-xs">
                <div className="rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] p-2">
                  <div className="text-[10px] font-medium text-[#475569]">Heuristic Engine</div>
                  <div className="font-mono text-sm font-bold text-[#2563EB]">
                    {scan.heuristic_score}/100
                  </div>
                </div>
                <div className="rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] p-2">
                  <div className="text-[10px] font-medium text-[#475569]">ML Text Prob.</div>
                  <div className="font-mono text-sm font-bold text-[#142B4A]">
                    {scan.ml_probability != null
                      ? `${(scan.ml_probability * 100).toFixed(1)}%`
                      : "N/A"}
                  </div>
                </div>
              </div>
            </GlassCard>

            <GlassCard className="p-6 lg:col-span-2">
              <div className="mb-4 flex items-center gap-2">
                <Mail className="h-4 w-4 text-[#2563EB]" />
                <h2 className="text-sm font-bold text-[#142B4A]">Sender &amp; Message Metadata</h2>
              </div>
              <div className="grid grid-cols-1 gap-3 text-xs sm:grid-cols-2">
                <div className="rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] p-3">
                  <div className="text-[10px] font-semibold uppercase text-[#475569]">Subject</div>
                  <div className="mt-0.5 font-semibold text-[#142B4A]">
                    {scan.subject || "(No subject)"}
                  </div>
                </div>
                <div className="rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] p-3">
                  <div className="text-[10px] font-semibold uppercase text-[#475569]">
                    From (Sender)
                  </div>
                  <div className="mt-0.5 font-mono text-[#2563EB]">
                    {scan.sender_name ? `${scan.sender_name} ` : ""}
                    &lt;{scan.sender_email || "Unknown"}&gt;
                  </div>
                </div>
                <div className="rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] p-3">
                  <div className="text-[10px] font-semibold uppercase text-[#475569]">
                    Recipient(s)
                  </div>
                  <div className="mt-0.5 font-mono text-[#142B4A]">
                    {scan.receiver_email || "Unspecified"}
                  </div>
                </div>
                <div className="rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] p-3">
                  <div className="text-[10px] font-semibold uppercase text-[#475569]">
                    Reply-To / Return-Path
                  </div>
                  <div className="mt-0.5 font-mono text-[#475569]">
                    {scan.reply_to || "N/A"} / {scan.return_path || "N/A"}
                  </div>
                </div>
              </div>

              <div className="mt-4 grid grid-cols-3 gap-3">
                <AuthPill label="SPF" value={scan.auth_results?.spf} />
                <AuthPill label="DKIM" value={scan.auth_results?.dkim} />
                <AuthPill label="DMARC" value={scan.auth_results?.dmarc} />
              </div>

              <div className="mt-4 rounded-lg border border-[#2563EB]/25 bg-[#EAF2FF] p-3 text-xs text-[#142B4A]">
                <span className="font-bold text-[#2563EB]">Evidence Summary: </span>
                {scan.evidence_summary}
              </div>
            </GlassCard>
          </div>

          {/* Detection Reasons & Recommended Actions */}
          <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
            <GlassCard className="p-6">
              <div className="mb-4 flex items-center gap-2">
                <ShieldAlert className="h-4 w-4 text-[#F59E0B]" />
                <h2 className="text-sm font-bold text-[#142B4A]">
                  Explainable Detection Findings ({scan.detection_reasons?.length || 0})
                </h2>
              </div>
              {!scan.detection_reasons?.length ? (
                <div className="flex items-center gap-2 rounded-lg border border-[#16A34A]/30 bg-[#16A34A]/10 p-4 text-xs font-medium text-[#16A34A]">
                  <ShieldCheck className="h-4 w-4 shrink-0" />
                  No suspicious rule or ML threat indicators were triggered.
                </div>
              ) : (
                <div className="space-y-3">
                  {scan.detection_reasons.map((r, i) => (
                    <div
                      key={i}
                      className="rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] p-3.5"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs font-bold text-[#142B4A]">{r.title}</span>
                        <div className="flex items-center gap-2">
                          <span className="rounded border border-[#DCE6F5] bg-white px-1.5 py-0.5 text-[10px] font-medium text-[#475569]">
                            {r.category}
                          </span>
                          <span className="font-mono text-xs font-bold text-[#DC2626]">
                            +{r.points} pts
                          </span>
                        </div>
                      </div>
                      <p className="mt-1 text-xs text-[#475569]">{r.detail}</p>
                      {r.evidence && (
                        <div className="mt-2 truncate rounded border border-[#DCE6F5] bg-white px-2.5 py-1 font-mono text-[11px] text-[#2563EB]">
                          {r.evidence}
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}

              {scan.ml_explanation?.available && (
                <div className="mt-4 rounded-lg border border-[#DCE6F5] bg-[#EAF2FF]/60 p-3.5 text-xs">
                  <div className="font-bold text-[#142B4A]">
                    ML Model Transparency ({scan.ml_explanation.model_name})
                  </div>
                  {scan.ml_explanation.top_phishing_terms?.length > 0 && (
                    <div className="mt-1.5 flex flex-wrap gap-1.5">
                      {scan.ml_explanation.top_phishing_terms.map((t) => (
                        <span
                          key={t.term}
                          className="rounded border border-[#2563EB]/30 bg-white px-2 py-0.5 font-mono text-[11px] font-medium text-[#2563EB]"
                        >
                          {t.term} (+{t.contribution})
                        </span>
                      ))}
                    </div>
                  )}
                  <p className="mt-2 text-[11px] text-[#475569]">
                    {scan.ml_explanation.scope_note}
                  </p>
                </div>
              )}
            </GlassCard>

            <div className="space-y-6">
              <GlassCard className="p-6">
                <div className="mb-4 flex items-center gap-2">
                  <CheckCircle2 className="h-4 w-4 text-[#16A34A]" />
                  <h2 className="text-sm font-bold text-[#142B4A]">Recommended Security Actions</h2>
                </div>
                <ul className="space-y-2.5">
                  {(scan.recommended_actions || []).map((action, idx) => (
                    <li
                      key={idx}
                      className="flex items-start gap-2.5 rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] p-3 text-xs text-[#142B4A]"
                    >
                      <span className="mt-0.5 flex h-4 w-4 shrink-0 items-center justify-center rounded-full bg-[#2563EB] font-mono text-[10px] font-bold text-white">
                        {idx + 1}
                      </span>
                      <span>{action}</span>
                    </li>
                  ))}
                </ul>
              </GlassCard>

              <GlassCard className="p-6">
                <div className="mb-3 flex items-center gap-2">
                  <Globe2 className="h-4 w-4 text-[#2563EB]" />
                  <h2 className="text-sm font-bold text-[#142B4A]">
                    Extracted IP &amp; GeoIP Summary ({scan.ips?.length || 0})
                  </h2>
                </div>
                <p className="mb-3 flex items-center gap-1.5 text-[11px] text-[#475569]">
                  <Info className="h-3.5 w-3.5 text-[#2563EB]" />
                  IP geolocation is approximate and never reveals exact physical location.
                </p>
                {!scan.ips?.length ? (
                  <p className="text-xs text-[#475569]">No IP addresses found in headers.</p>
                ) : (
                  <div className="space-y-2">
                    {scan.ips.map((ip) => (
                      <div
                        key={ip.id}
                        className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] px-3 py-2.5 text-xs"
                      >
                        <div>
                          <div className="font-mono font-bold text-[#142B4A]">{ip.ip_address}</div>
                          <div className="text-[11px] text-[#475569]">
                            Header: {ip.source_header} •{" "}
                            {ip.is_public ? "Public IP" : "Private / Reserved"}
                          </div>
                        </div>
                        <div className="text-right">
                          {ip.lookup_status === "resolved" ? (
                            <>
                              <div className="font-semibold text-[#2563EB]">
                                {[ip.city, ip.region, ip.country].filter(Boolean).join(", ") ||
                                  "Location Not Available"}
                              </div>
                              <div className="font-mono text-[11px] text-[#475569]">
                                {ip.isp || "Unknown ISP"}
                              </div>
                            </>
                          ) : (
                            <span className="font-medium text-[#B45309]">
                              Location Not Available
                            </span>
                          )}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </GlassCard>
            </div>
          </div>

          {/* Suspicious URLs Table */}
          <GlassCard className="p-6">
            <div className="mb-4 flex items-center gap-2">
              <Link2 className="h-4 w-4 text-[#2563EB]" />
              <h2 className="text-sm font-bold text-[#142B4A]">
                Extracted URLs ({scan.urls?.length || 0})
              </h2>
            </div>
            {!scan.urls?.length ? (
              <p className="text-xs text-[#475569]">No HTTP/HTTPS URLs detected in message body.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-[#DCE6F5] text-[11px] font-bold uppercase text-[#475569]">
                    <tr>
                      <th className="py-2.5 pr-4">URL</th>
                      <th className="py-2.5 pr-4">Domain</th>
                      <th className="py-2.5 pr-4">Risk</th>
                      <th className="py-2.5">Forensic Flags</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#DCE6F5]">
                    {scan.urls.map((u) => (
                      <tr key={u.id}>
                        <td className="max-w-xs break-all py-3 pr-4 font-mono text-[#142B4A]">
                          {u.url}
                          {u.anchor_text && (
                            <div className="mt-0.5 text-[11px] text-[#475569]">
                              Anchor: &ldquo;{u.anchor_text}&rdquo;
                            </div>
                          )}
                        </td>
                        <td className="py-3 pr-4 font-mono font-medium text-[#2563EB]">
                          {u.domain || "N/A"}
                        </td>
                        <td className="py-3 pr-4">
                          <span
                            className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[11px] font-semibold ${
                              u.is_suspicious
                                ? "border-[#DC2626]/30 bg-[#DC2626]/10 text-[#DC2626]"
                                : "border-[#16A34A]/30 bg-[#16A34A]/10 text-[#16A34A]"
                            }`}
                          >
                            {u.is_suspicious && <AlertTriangle className="h-3 w-3" />}
                            {u.risk_score}/100
                          </span>
                        </td>
                        <td className="py-3 text-[#475569]">
                          {u.flags?.length ? u.flags.join(" • ") : "No suspicious indicators"}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </GlassCard>

          {/* Header & Body Inspection Tabs */}
          <GlassCard className="p-6">
            <div className="mb-4 flex gap-2 border-b border-[#DCE6F5] pb-3">
              {[
                { id: "headers", label: "Parsed Headers & Hops" },
                { id: "raw", label: "Raw Headers" },
                { id: "body", label: "Extracted Body Text" },
              ].map((t) => (
                <button
                  key={t.id}
                  onClick={() => setTab(t.id)}
                  className={`rounded-lg px-3 py-1.5 text-xs font-semibold transition ${
                    tab === t.id
                      ? "bg-[#2563EB] text-white"
                      : "bg-[#F8FAFF] text-[#475569] border border-[#DCE6F5] hover:text-[#142B4A]"
                  }`}
                >
                  {t.label}
                </button>
              ))}
            </div>

            {tab === "headers" && (
              <div className="max-h-80 space-y-1.5 overflow-y-auto font-mono text-xs">
                {(scan.parsed_headers?.all_headers || []).length === 0 ? (
                  <p className="text-[#475569]">No RFC email headers were provided.</p>
                ) : (
                  scan.parsed_headers.all_headers.map((h, i) => (
                    <div
                      key={i}
                      className="rounded border border-[#DCE6F5] bg-[#F8FAFF] px-3 py-2"
                    >
                      <span className="font-bold text-[#2563EB]">{h.name}: </span>
                      <span className="break-all text-[#142B4A]">{h.value}</span>
                    </div>
                  ))
                )}
              </div>
            )}

            {tab === "raw" && (
              <pre className="max-h-80 overflow-auto rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] p-4 font-mono text-xs text-[#142B4A]">
                {scan.raw_headers || "No raw headers available."}
              </pre>
            )}

            {tab === "body" && (
              <pre className="max-h-80 overflow-auto whitespace-pre-wrap rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] p-4 font-mono text-xs text-[#142B4A]">
                {scan.body_text || "No textual body extracted."}
              </pre>
            )}
          </GlassCard>
        </div>
      )}
    </Layout>
  );
}
