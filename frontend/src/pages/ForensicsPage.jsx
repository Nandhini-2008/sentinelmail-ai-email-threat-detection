import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Download, FileSearch, Search, Trash2 } from "lucide-react";
import apiClient from "../api/client";
import GlassCard from "../components/GlassCard";
import Layout from "../components/Layout";
import RiskBadge from "../components/RiskBadge";

export default function ForensicsPage() {
  const [cases, setCases] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [search, setSearch] = useState("");
  const [classification, setClassification] = useState("");
  const [caseStatus, setCaseStatus] = useState("");

  const fetchCases = async () => {
    setLoading(true);
    setError("");
    try {
      const params = {};
      if (search.trim()) params.search = search.trim();
      if (classification) params.classification = classification;
      if (caseStatus) params.case_status = caseStatus;
      const res = await apiClient.get("/api/forensics", { params });
      setCases(res.data || []);
    } catch (err) {
      setError(err.response?.data?.detail || "Failed to load forensic cases.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchCases();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [classification, caseStatus]);

  const handleSearchSubmit = (e) => {
    e.preventDefault();
    fetchCases();
  };

  const handleDownloadPdf = async (investigationId) => {
    setError("");
    try {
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
    } catch (err) {
      setError(err.response?.data?.detail || "Failed to generate PDF report.");
    }
  };

  const handleDelete = async (scanId) => {
    if (!window.confirm("Delete this forensic scan record permanently?")) return;
    setError("");
    try {
      await apiClient.delete(`/api/scans/${scanId}`);
      fetchCases();
    } catch (err) {
      setError(err.response?.data?.detail || "Failed to delete scan record.");
    }
  };

  return (
    <Layout
      title="Forensic Intelligence Vault"
      subtitle="Searchable email investigation records, evidence summaries, and PDF forensic reports"
    >
      <div className="space-y-6">
        <GlassCard className="p-5">
          <form onSubmit={handleSearchSubmit} className="flex flex-col gap-3 md:flex-row">
            <div className="relative flex-1">
              <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search by Investigation ID (INV-...), sender, or subject..."
                className="w-full rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] py-2 pl-9 pr-3 text-xs text-[#142B4A] placeholder-slate-400 focus:border-[#2563EB] focus:bg-white focus:outline-none"
              />
            </div>
            <select
              value={classification}
              onChange={(e) => setClassification(e.target.value)}
              className="rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] px-3 py-2 text-xs text-[#142B4A] focus:border-[#2563EB] focus:bg-white focus:outline-none"
            >
              <option value="">All Classifications</option>
              <option value="MALICIOUS">MALICIOUS</option>
              <option value="SUSPICIOUS">SUSPICIOUS</option>
              <option value="SAFE">SAFE</option>
            </select>
            <select
              value={caseStatus}
              onChange={(e) => setCaseStatus(e.target.value)}
              className="rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] px-3 py-2 text-xs text-[#142B4A] focus:border-[#2563EB] focus:bg-white focus:outline-none"
            >
              <option value="">All Case Statuses</option>
              <option value="Open">Open</option>
              <option value="Under Review">Under Review</option>
              <option value="Closed">Closed</option>
            </select>
            <button
              type="submit"
              className="rounded-lg bg-[#2563EB] px-4 py-2 text-xs font-semibold text-white shadow-sm hover:bg-[#1D4ED8]"
            >
              Search
            </button>
          </form>
        </GlassCard>

        {error && (
          <GlassCard className="border-[#DC2626]/30 bg-[#DC2626]/10 px-4 py-3 text-xs text-[#DC2626]">
            {error}
          </GlassCard>
        )}

        <GlassCard className="p-5">
          {loading ? (
            <div className="py-12 text-center text-xs text-[#475569]">
              Loading forensic investigations...
            </div>
          ) : cases.length === 0 ? (
            <div className="py-12 text-center text-xs text-[#475569]">
              <FileSearch className="mx-auto mb-2 h-6 w-6 text-slate-400" />
              No forensic investigations found.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[#DCE6F5] text-[11px] font-bold uppercase text-[#475569]">
                  <tr>
                    <th className="py-2.5 pr-4">Investigation ID</th>
                    <th className="py-2.5 pr-4">Subject &amp; Sender</th>
                    <th className="py-2.5 pr-4">Score / Verdict</th>
                    <th className="py-2.5 pr-4">Artifacts</th>
                    <th className="py-2.5 pr-4">Status</th>
                    <th className="py-2.5 pr-4">Scanned At</th>
                    <th className="py-2.5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#DCE6F5]">
                  {cases.map((c) => (
                    <tr key={c.id} className="hover:bg-[#EAF2FF]/50">
                      <td className="py-3 pr-4 font-mono">
                        <Link
                          to={`/forensics/${c.investigation_id}`}
                          className="font-semibold text-[#2563EB] hover:underline"
                        >
                          {c.investigation_id}
                        </Link>
                      </td>
                      <td className="max-w-xs py-3 pr-4">
                        <div className="truncate font-semibold text-[#142B4A]">
                          {c.subject || "(No subject)"}
                        </div>
                        <div className="truncate text-[11px] text-[#475569]">
                          {c.sender_email || "Unknown sender"}
                        </div>
                      </td>
                      <td className="py-3 pr-4">
                        <div className="flex items-center gap-2">
                          <span className="font-mono font-bold text-[#142B4A]">
                            {c.threat_score}
                          </span>
                          <RiskBadge classification={c.classification} />
                        </div>
                      </td>
                      <td className="py-3 pr-4 text-[11px] text-[#475569]">
                        {c.url_count} URL(s) • {c.ip_count} IP(s)
                      </td>
                      <td className="py-3 pr-4">
                        <span className="rounded border border-[#DCE6F5] bg-[#F8FAFF] px-2 py-0.5 text-[11px] font-medium text-[#142B4A]">
                          {c.case_status}
                        </span>
                      </td>
                      <td className="py-3 pr-4 font-mono text-[11px] text-[#475569]">
                        {new Date(c.scanned_at).toLocaleString()}
                      </td>
                      <td className="py-3 text-right">
                        <div className="inline-flex items-center gap-2">
                          <Link
                            to={`/forensics/${c.investigation_id}`}
                            className="rounded border border-[#DCE6F5] bg-white px-2.5 py-1 text-[11px] font-semibold text-[#142B4A] hover:border-[#2563EB] hover:text-[#2563EB]"
                          >
                            Inspect
                          </Link>
                          <button
                            onClick={() => handleDownloadPdf(c.investigation_id)}
                            className="inline-flex items-center gap-1 rounded bg-[#2563EB] px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-[#1D4ED8]"
                          >
                            <Download className="h-3 w-3" /> PDF
                          </button>
                          <button
                            onClick={() => handleDelete(c.id)}
                            className="rounded border border-[#DCE6F5] bg-white p-1 text-slate-400 hover:border-[#DC2626]/40 hover:text-[#DC2626]"
                            title="Delete scan"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </GlassCard>
      </div>
    </Layout>
  );
}
