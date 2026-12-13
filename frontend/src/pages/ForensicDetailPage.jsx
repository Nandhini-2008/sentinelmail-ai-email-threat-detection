import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { ArrowLeft, Download, Save, ShieldAlert } from "lucide-react";
import apiClient from "../api/client";
import GlassCard from "../components/GlassCard";
import Layout from "../components/Layout";
import RiskBadge from "../components/RiskBadge";

export default function ForensicDetailPage() {
  const { investigationId } = useParams();
  const [dossier, setDossier] = useState(null);
  const [loading, setLoading] = useState(true);
  const [caseStatus, setCaseStatus] = useState("Open");
  const [evidenceSummary, setEvidenceSummary] = useState("");
  const [analystNotes, setAnalystNotes] = useState("");
  const [saving, setSaving] = useState(false);
  const [saveMessage, setSaveMessage] = useState("");
  const [saveError, setSaveError] = useState("");

  useEffect(() => {
    apiClient
      .get(`/api/forensics/${investigationId}`)
      .then((res) => {
        setDossier(res.data);
        setCaseStatus(res.data.case_status);
        setEvidenceSummary(res.data.evidence_summary || "");
        setAnalystNotes(res.data.analyst_notes || "");
      })
      .finally(() => setLoading(false));
  }, [investigationId]);

  const handleSave = async (e) => {
    e.preventDefault();
    setSaving(true);
    setSaveMessage("");
    setSaveError("");
    try {
      const res = await apiClient.patch(`/api/forensics/${investigationId}`, {
        case_status: caseStatus,
        evidence_summary: evidenceSummary,
        analyst_notes: analystNotes,
      });
      setDossier(res.data);
      setSaveMessage("Forensic dossier updated.");
    } catch (err) {
      setSaveError(err.response?.data?.detail || "Failed to update forensic dossier.");
    } finally {
      setSaving(false);
    }
  };

  const handleDownloadPdf = async () => {
    const res = await apiClient.get(`/api/forensics/${investigationId}/pdf`, {
      responseType: "blob",
    });
    const url = window.URL.createObjectURL(new Blob([res.data], { type: "application/pdf" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `${investigationId}_forensic_report.pdf`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.URL.revokeObjectURL(url);
  };

  return (
    <Layout
      title={`Forensic Dossier: ${investigationId}`}
      subtitle="Immutable metadata, indicator evidence, analyst notes, and PDF export"
    >
      {loading ? (
        <div className="flex h-64 items-center justify-center">
          <div className="h-9 w-9 animate-spin rounded-full border-2 border-[#2563EB] border-t-transparent" />
        </div>
      ) : !dossier ? (
        <GlassCard className="p-6 text-sm text-[#DC2626]">Forensic investigation not found.</GlassCard>
      ) : (
        <div className="space-y-6">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <Link
              to="/forensics"
              className="inline-flex items-center gap-1.5 text-xs font-semibold text-[#475569] hover:text-[#2563EB]"
            >
              <ArrowLeft className="h-4 w-4" /> Back to Forensic Vault
            </Link>
            <div className="flex items-center gap-2.5">
              <Link
                to={`/scans/${dossier.id}`}
                className="rounded-lg border border-[#DCE6F5] bg-white px-3 py-2 text-xs font-semibold text-[#142B4A] hover:border-[#2563EB] hover:text-[#2563EB]"
              >
                View Threat Analysis
              </Link>
              <button
                onClick={handleDownloadPdf}
                className="inline-flex items-center gap-1.5 rounded-lg bg-[#2563EB] px-4 py-2 text-xs font-semibold text-white shadow-md shadow-blue-600/20 hover:bg-[#1D4ED8]"
              >
                <Download className="h-3.5 w-3.5" /> Export PDF Report
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
            <GlassCard className="p-6 lg:col-span-2">
              <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
                <div>
                  <div className="font-mono text-xs font-bold text-[#2563EB]">
                    {dossier.investigation_id}
                  </div>
                  <h2 className="mt-0.5 text-base font-bold text-[#142B4A]">
                    {dossier.subject || "(No subject)"}
                  </h2>
                </div>
                <div className="flex items-center gap-3">
                  <span className="font-mono text-lg font-bold text-[#142B4A]">
                    {dossier.threat_score}/100
                  </span>
                  <RiskBadge classification={dossier.classification} size="lg" />
                </div>
              </div>

              <div className="grid grid-cols-1 gap-3 text-xs sm:grid-cols-2">
                <div className="rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] p-3">
                  <span className="text-[10px] font-semibold uppercase text-[#475569]">Sender</span>
                  <div className="mt-0.5 font-mono text-[#142B4A]">
                    {dossier.sender_name ? `${dossier.sender_name} ` : ""}&lt;
                    {dossier.sender_email || "Unknown"}&gt;
                  </div>
                </div>
                <div className="rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] p-3">
                  <span className="text-[10px] font-semibold uppercase text-[#475569]">
                    Recipient(s)
                  </span>
                  <div className="mt-0.5 font-mono text-[#142B4A]">
                    {dossier.receiver_email || "Unspecified"}
                  </div>
                </div>
                <div className="rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] p-3">
                  <span className="text-[10px] font-semibold uppercase text-[#475569]">
                    Scan Timestamp
                  </span>
                  <div className="mt-0.5 font-mono text-[#142B4A]">
                    {new Date(dossier.scanned_at).toISOString()}
                  </div>
                </div>
                <div className="rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] p-3">
                  <span className="text-[10px] font-semibold uppercase text-[#475569]">
                    Message-ID
                  </span>
                  <div className="mt-0.5 truncate font-mono text-[#142B4A]">
                    {dossier.message_id || "N/A"}
                  </div>
                </div>
              </div>

              <div className="mt-5">
                <h3 className="mb-2 flex items-center gap-1.5 text-xs font-bold uppercase tracking-wider text-[#142B4A]">
                  <ShieldAlert className="h-3.5 w-3.5 text-[#F59E0B]" /> Detection Findings
                </h3>
                <div className="space-y-2">
                  {(dossier.detection_reasons || []).length === 0 ? (
                    <p className="text-xs text-[#475569]">No threat indicators triggered.</p>
                  ) : (
                    dossier.detection_reasons.map((r, i) => (
                      <div
                        key={i}
                        className="rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] p-3 text-xs"
                      >
                        <div className="flex justify-between font-bold text-[#142B4A]">
                          <span>{r.title}</span>
                          <span className="font-mono text-[#DC2626]">+{r.points}</span>
                        </div>
                        <p className="mt-1 text-[#475569]">{r.detail}</p>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </GlassCard>

            {/* Case Management Form */}
            <GlassCard className="p-6">
              <h2 className="mb-4 text-sm font-bold text-[#142B4A]">
                Case Management &amp; Notes
              </h2>
              <form onSubmit={handleSave} className="space-y-4">
                <div>
                  <label className="mb-1 block text-xs font-semibold text-[#142B4A]">
                    Case Status
                  </label>
                  <select
                    value={caseStatus}
                    onChange={(e) => setCaseStatus(e.target.value)}
                    className="w-full rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] px-3 py-2 text-xs text-[#142B4A] focus:border-[#2563EB] focus:bg-white focus:outline-none"
                  >
                    <option value="Open">Open</option>
                    <option value="Under Review">Under Review</option>
                    <option value="Closed">Closed</option>
                  </select>
                </div>

                <div>
                  <label className="mb-1 block text-xs font-semibold text-[#142B4A]">
                    Evidence Summary
                  </label>
                  <textarea
                    rows={4}
                    value={evidenceSummary}
                    onChange={(e) => setEvidenceSummary(e.target.value)}
                    className="w-full rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] p-2.5 text-xs text-[#142B4A] focus:border-[#2563EB] focus:bg-white focus:outline-none"
                  />
                </div>

                <div>
                  <label className="mb-1 block text-xs font-semibold text-[#142B4A]">
                    Analyst Investigation Notes
                  </label>
                  <textarea
                    rows={4}
                    value={analystNotes}
                    onChange={(e) => setAnalystNotes(e.target.value)}
                    placeholder="Record triage findings, escalation ticket ID, or containment confirmation..."
                    className="w-full rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] p-2.5 text-xs text-[#142B4A] placeholder-slate-400 focus:border-[#2563EB] focus:bg-white focus:outline-none"
                  />
                </div>

                {saveMessage && (
                  <p className="text-xs font-medium text-[#16A34A]">{saveMessage}</p>
                )}
                {saveError && <p className="text-xs font-medium text-[#DC2626]">{saveError}</p>}

                <button
                  type="submit"
                  disabled={saving}
                  className="inline-flex w-full items-center justify-center gap-2 rounded-lg bg-[#2563EB] py-2.5 text-xs font-semibold text-white shadow-sm hover:bg-[#1D4ED8] disabled:opacity-50"
                >
                  <Save className="h-3.5 w-3.5" />
                  {saving ? "Saving..." : "Save Case Updates"}
                </button>
              </form>
            </GlassCard>
          </div>
        </div>
      )}
    </Layout>
  );
}
