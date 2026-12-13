import { useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import {
  AlertCircle,
  FileText,
  FlaskConical,
  ScanSearch,
  Sparkles,
  Upload,
} from "lucide-react";
import apiClient from "../api/client";
import GlassCard from "../components/GlassCard";
import Layout from "../components/Layout";

export default function ScannerPage() {
  const navigate = useNavigate();
  const [mode, setMode] = useState("paste");
  const [rawEmail, setRawEmail] = useState("");
  const [emlFile, setEmlFile] = useState(null);
  const [senderOverride, setSenderOverride] = useState("");
  const [recipientOverride, setRecipientOverride] = useState("");
  const [subjectOverride, setSubjectOverride] = useState("");
  const [samples, setSamples] = useState([]);
  const [error, setError] = useState("");
  const [scanning, setScanning] = useState(false);

  useEffect(() => {
    apiClient
      .get("/api/scans/samples")
      .then((res) => setSamples(res.data?.samples || []))
      .catch(() => {});
  }, []);

  const handleLoadSample = (sample) => {
    setMode("paste");
    setRawEmail(sample.raw_email);
    setSenderOverride("");
    setRecipientOverride("");
    setSubjectOverride("");
    setError("");
  };

  const handleFileChange = (e) => {
    const file = e.target.files?.[0];
    if (file) {
      setEmlFile(file);
      setError("");
    }
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");

    if (mode === "paste" && rawEmail.trim().length < 5) {
      setError("Please paste raw email headers/body content (minimum 5 characters).");
      return;
    }
    if (mode === "eml" && !emlFile) {
      setError("Please select a .eml file to upload.");
      return;
    }

    setScanning(true);
    try {
      let res;
      if (mode === "paste") {
        res = await apiClient.post("/api/scans/text", {
          raw_email: rawEmail,
          sender_override: senderOverride.trim() || null,
          recipient_override: recipientOverride.trim() || null,
          subject_override: subjectOverride.trim() || null,
        });
      } else {
        const formData = new FormData();
        formData.append("file", emlFile);
        if (senderOverride.trim()) formData.append("sender_override", senderOverride.trim());
        if (recipientOverride.trim())
          formData.append("recipient_override", recipientOverride.trim());
        if (subjectOverride.trim()) formData.append("subject_override", subjectOverride.trim());
        res = await apiClient.post("/api/scans/eml", formData, {
          headers: { "Content-Type": "multipart/form-data" },
        });
      }
      navigate(`/scans/${res.data.id}`);
    } catch (err) {
      setError(err.response?.data?.detail || "Email analysis failed. Please verify the input.");
    } finally {
      setScanning(false);
    }
  };

  return (
    <Layout
      title="Email Threat Detection Engine"
      subtitle="Analyze raw RFC-5322 email headers, .eml artifacts, URLs, and social engineering payloads"
    >
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-3">
        <div className="lg:col-span-2">
          <GlassCard className="p-6">
            {/* Input Mode Tabs */}
            <div className="mb-5 flex flex-wrap items-center gap-2 border-b border-[#DCE6F5] pb-4">
              <button
                type="button"
                onClick={() => setMode("paste")}
                className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-semibold transition ${
                  mode === "paste"
                    ? "bg-[#2563EB] text-white shadow-sm"
                    : "bg-[#F8FAFF] text-[#475569] border border-[#DCE6F5] hover:text-[#142B4A]"
                }`}
              >
                <FileText className="h-4 w-4" />
                Paste Email Content / Headers
              </button>
              <button
                type="button"
                onClick={() => setMode("eml")}
                className={`inline-flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs font-semibold transition ${
                  mode === "eml"
                    ? "bg-[#2563EB] text-white shadow-sm"
                    : "bg-[#F8FAFF] text-[#475569] border border-[#DCE6F5] hover:text-[#142B4A]"
                }`}
              >
                <Upload className="h-4 w-4" />
                Upload .EML File
              </button>
            </div>

            {error && (
              <div className="mb-4 flex items-start gap-2.5 rounded-lg border border-[#DC2626]/30 bg-[#DC2626]/10 px-3.5 py-2.5 text-xs text-[#DC2626]">
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#DC2626]" />
                <span>{error}</span>
              </div>
            )}

            <form onSubmit={handleSubmit} className="space-y-4">
              {mode === "paste" ? (
                <div>
                  <label className="mb-1.5 block text-xs font-semibold text-[#142B4A]">
                    Raw Email Source or Body Text
                  </label>
                  <textarea
                    rows={12}
                    value={rawEmail}
                    onChange={(e) => setRawEmail(e.target.value)}
                    placeholder={
                      "Paste full email headers + body (From, Received, Authentication-Results, Subject, body) or plain email message text..."
                    }
                    className="w-full rounded-xl border border-[#DCE6F5] bg-[#F8FAFF] p-3.5 font-mono text-xs leading-relaxed text-[#142B4A] placeholder-slate-400 focus:border-[#2563EB] focus:bg-white focus:outline-none focus:ring-2 focus:ring-[#2563EB]/15"
                  />
                </div>
              ) : (
                <div>
                  <label className="mb-1.5 block text-xs font-semibold text-[#142B4A]">
                    Select .eml Artifact (Max 10 MB)
                  </label>
                  <label className="flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed border-[#BFD1EC] bg-[#F8FAFF] px-6 py-12 text-center transition hover:border-[#2563EB] hover:bg-[#EAF2FF]/50">
                    <Upload className="mb-3 h-8 w-8 text-[#2563EB]" />
                    <span className="text-sm font-semibold text-[#142B4A]">
                      {emlFile ? emlFile.name : "Click to choose a .eml email file"}
                    </span>
                    <span className="mt-1 text-xs text-[#475569]">
                      {emlFile
                        ? `${(emlFile.size / 1024).toFixed(1)} KB ready for forensic parsing`
                        : "Supports RFC-5322 .eml MIME messages with attachments and headers"}
                    </span>
                    <input
                      type="file"
                      accept=".eml,.txt"
                      onChange={handleFileChange}
                      className="hidden"
                    />
                  </label>
                </div>
              )}

              {/* Optional Metadata Fields */}
              <div className="rounded-xl border border-[#DCE6F5] bg-[#F8FAFF] p-4">
                <div className="mb-3 text-xs font-semibold text-[#142B4A]">
                  Optional Metadata Overrides (when headers are absent)
                </div>
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                  <input
                    type="text"
                    value={senderOverride}
                    onChange={(e) => setSenderOverride(e.target.value)}
                    placeholder="Sender (e.g. alerts@domain.com)"
                    className="rounded-lg border border-[#DCE6F5] bg-white px-3 py-2 text-xs text-[#142B4A] placeholder-slate-400 focus:border-[#2563EB] focus:outline-none"
                  />
                  <input
                    type="text"
                    value={recipientOverride}
                    onChange={(e) => setRecipientOverride(e.target.value)}
                    placeholder="Recipient (e.g. user@corp.com)"
                    className="rounded-lg border border-[#DCE6F5] bg-white px-3 py-2 text-xs text-[#142B4A] placeholder-slate-400 focus:border-[#2563EB] focus:outline-none"
                  />
                  <input
                    type="text"
                    value={subjectOverride}
                    onChange={(e) => setSubjectOverride(e.target.value)}
                    placeholder="Subject line"
                    className="rounded-lg border border-[#DCE6F5] bg-white px-3 py-2 text-xs text-[#142B4A] placeholder-slate-400 focus:border-[#2563EB] focus:outline-none"
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={scanning}
                className="inline-flex w-full items-center justify-center gap-2 rounded-xl bg-[#2563EB] py-3 text-sm font-semibold text-white shadow-md shadow-blue-600/20 transition hover:bg-[#1D4ED8] disabled:opacity-50"
              >
                <ScanSearch className="h-4 w-4" />
                {scanning ? "Running Threat, GeoIP & Forensic Analysis..." : "Analyze Email Threat"}
              </button>
            </form>
          </GlassCard>
        </div>

        {/* Right Sidebar: Pipeline Info & Test Samples */}
        <div className="space-y-6">
          <GlassCard className="p-5">
            <div className="mb-3 flex items-center gap-2">
              <Sparkles className="h-4 w-4 text-[#2563EB]" />
              <h2 className="text-sm font-bold text-[#142B4A]">Inspection Pipeline</h2>
            </div>
            <ul className="space-y-2.5 text-xs text-[#475569]">
              <li className="rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] p-2.5">
                <strong className="text-[#142B4A]">1. Header &amp; Auth Forensics:</strong> Extracts Received hops, SPF, DKIM, DMARC, Return-Path &amp; Reply-To mismatches.
              </li>
              <li className="rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] p-2.5">
                <strong className="text-[#142B4A]">2. URL &amp; Domain Analysis:</strong> Checks IP URLs, Punycode, lookalike brands, shorteners, and anchor spoofing.
              </li>
              <li className="rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] p-2.5">
                <strong className="text-[#142B4A]">3. Explainable + ML Scoring:</strong> Combines deterministic rules with a Scikit-learn TF-IDF + LogisticRegression text classifier.
              </li>
              <li className="rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] p-2.5">
                <strong className="text-[#142B4A]">4. GeoIP &amp; PDF Dossier:</strong> Extracts header IPs, classifies private/public scope, resolves approximate GeoIP, and logs an Investigation ID.
              </li>
            </ul>
          </GlassCard>

          <GlassCard className="p-5">
            <div className="mb-3 flex items-center gap-2">
              <FlaskConical className="h-4 w-4 text-[#2563EB]" />
              <h2 className="text-sm font-bold text-[#142B4A]">Test Email Samples</h2>
            </div>
            <p className="mb-3 text-[11px] text-[#475569]">
              Load realistic sample .eml payloads into the scanner to verify detection across severity levels.
            </p>
            <div className="space-y-2">
              {samples.map((s) => (
                <button
                  key={s.id}
                  type="button"
                  onClick={() => handleLoadSample(s)}
                  className="w-full rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] p-3 text-left transition hover:border-[#2563EB] hover:bg-white"
                >
                  <div className="text-xs font-semibold text-[#2563EB]">{s.label}</div>
                  <div className="mt-0.5 text-[11px] text-[#475569]">{s.description}</div>
                </button>
              ))}
            </div>
          </GlassCard>
        </div>
      </div>
    </Layout>
  );
}
