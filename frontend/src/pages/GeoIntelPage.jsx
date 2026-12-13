import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { Globe2, Info, Search, ShieldAlert } from "lucide-react";
import apiClient from "../api/client";
import GeoWorldMap from "../components/GeoWorldMap";
import GlassCard from "../components/GlassCard";
import Layout from "../components/Layout";
import RiskBadge from "../components/RiskBadge";

export default function GeoIntelPage() {
  const [records, setRecords] = useState([]);
  const [disclaimer, setDisclaimer] = useState(
    "IP geolocation is approximate (based on ISP/registry routing data) and never reveals an exact physical location."
  );
  const [loading, setLoading] = useState(true);
  const [filter, setFilter] = useState("all");
  const [selectedId, setSelectedId] = useState(null);

  const [lookupIp, setLookupIp] = useState("");
  const [lookupResult, setLookupResult] = useState(null);
  const [lookupError, setLookupError] = useState("");
  const [lookingUp, setLookingUp] = useState(false);

  useEffect(() => {
    apiClient
      .get("/api/geoip/records")
      .then((res) => {
        setRecords(res.data?.records || []);
        if (res.data?.disclaimer) setDisclaimer(res.data.disclaimer);
      })
      .finally(() => setLoading(false));
  }, []);

  const handleManualLookup = async (e) => {
    e.preventDefault();
    setLookupError("");
    if (!lookupIp.trim()) return;
    setLookingUp(true);
    try {
      const res = await apiClient.post("/api/geoip/lookup", {
        ip_address: lookupIp.trim(),
      });
      setLookupResult(res.data);
      setSelectedId("manual-lookup");
    } catch (err) {
      setLookupError(err.response?.data?.detail || "IP lookup failed.");
    } finally {
      setLookingUp(false);
    }
  };

  const mapMarkers = useMemo(() => {
    const resolved = records.filter(
      (r) =>
        r.lookup_status === "resolved" &&
        typeof r.latitude === "number" &&
        typeof r.longitude === "number"
    );
    if (
      lookupResult &&
      lookupResult.lookup_status === "resolved" &&
      typeof lookupResult.latitude === "number"
    ) {
      return [
        { ...lookupResult, id: "manual-lookup", classification: "LOOKUP" },
        ...resolved,
      ];
    }
    return resolved;
  }, [records, lookupResult]);

  const filteredRecords = useMemo(() => {
    return records.filter((r) => {
      if (filter === "public") return r.is_public;
      if (filter === "private") return !r.is_public;
      if (filter === "resolved") return r.lookup_status === "resolved";
      if (filter === "unavailable") return r.lookup_status === "unavailable";
      return true;
    });
  }, [records, filter]);

  return (
    <Layout
      title="Geolocation Intelligence"
      subtitle="Approximate network origin mapping for extracted sender and relay IP addresses"
    >
      <div className="space-y-6">
        {/* Accuracy Disclaimer Banner */}
        <div className="flex items-start gap-3 rounded-xl border border-[#2563EB]/25 bg-white px-4 py-3 text-xs text-[#142B4A] shadow-sm">
          <Info className="mt-0.5 h-4 w-4 shrink-0 text-[#2563EB]" />
          <div>
            <strong className="text-[#2563EB]">Approximate GeoIP Notice: </strong>
            {disclaimer} Private, reserved, or unresolvable IPs explicitly display &ldquo;Location Not Available&rdquo;.
          </div>
        </div>

        {/* Interactive World Map */}
        <GlassCard className="p-4">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Globe2 className="h-4 w-4 text-[#2563EB]" />
              <h2 className="text-sm font-bold text-[#142B4A]">
                Interactive Threat Origin Map ({mapMarkers.length} Plotted IP
                {mapMarkers.length === 1 ? "" : "s"})
              </h2>
            </div>
            <span className="text-[11px] text-[#475569]">
              Drag to pan • Use +/- to zoom • Click pins to inspect
            </span>
          </div>
          <GeoWorldMap
            markers={mapMarkers}
            selectedId={selectedId}
            onSelect={(m) => setSelectedId(m.id)}
          />
        </GlassCard>

        {/* Manual IP Lookup Tool */}
        <GlassCard className="p-5">
          <h2 className="mb-3 text-sm font-bold text-[#142B4A]">Direct IP Intelligence Lookup</h2>
          <form onSubmit={handleManualLookup} className="flex flex-col gap-3 sm:flex-row">
            <div className="relative flex-1">
              <Search className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
              <input
                type="text"
                value={lookupIp}
                onChange={(e) => setLookupIp(e.target.value)}
                placeholder="Enter IPv4 or IPv6 address (e.g. 1.1.1.1 or 192.168.1.1)"
                className="w-full rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] py-2 pl-9 pr-3 font-mono text-xs text-[#142B4A] placeholder-slate-400 focus:border-[#2563EB] focus:bg-white focus:outline-none"
              />
            </div>
            <button
              type="submit"
              disabled={lookingUp}
              className="rounded-lg bg-[#2563EB] px-5 py-2 text-xs font-semibold text-white shadow-sm hover:bg-[#1D4ED8] disabled:opacity-50"
            >
              {lookingUp ? "Resolving..." : "Inspect IP"}
            </button>
          </form>

          {lookupError && <p className="mt-3 text-xs text-[#DC2626]">{lookupError}</p>}

          {lookupResult && (
            <div className="mt-4 grid grid-cols-1 gap-3 rounded-xl border border-[#DCE6F5] bg-[#F8FAFF] p-4 text-xs sm:grid-cols-4">
              <div>
                <div className="text-[10px] font-semibold uppercase text-[#475569]">IP / Scope</div>
                <div className="mt-0.5 font-mono font-bold text-[#142B4A]">
                  {lookupResult.ip_address}
                </div>
                <div className="text-[11px] font-medium text-[#2563EB]">
                  {!lookupResult.is_valid
                    ? "Invalid IP"
                    : lookupResult.is_public
                    ? `Public IPv${lookupResult.ip_version}`
                    : lookupResult.is_private
                    ? `Private IPv${lookupResult.ip_version}`
                    : `Reserved IPv${lookupResult.ip_version}`}
                </div>
              </div>
              <div>
                <div className="text-[10px] font-semibold uppercase text-[#475569]">
                  Approximate Location
                </div>
                <div className="mt-0.5 font-semibold text-[#142B4A]">
                  {lookupResult.lookup_status === "resolved"
                    ? [lookupResult.city, lookupResult.region, lookupResult.country]
                        .filter(Boolean)
                        .join(", ") || "Location Not Available"
                    : "Location Not Available"}
                </div>
              </div>
              <div>
                <div className="text-[10px] font-semibold uppercase text-[#475569]">
                  Coordinates
                </div>
                <div className="mt-0.5 font-mono text-[#142B4A]">
                  {lookupResult.latitude != null && lookupResult.longitude != null
                    ? `${lookupResult.latitude.toFixed(4)}, ${lookupResult.longitude.toFixed(4)}`
                    : "N/A"}
                </div>
              </div>
              <div>
                <div className="text-[10px] font-semibold uppercase text-[#475569]">
                  Lookup Status / ISP
                </div>
                <div className="mt-0.5 font-medium text-[#142B4A]">
                  {lookupResult.isp || lookupResult.lookup_status}
                </div>
                <div className="text-[11px] text-[#475569]">{lookupResult.lookup_message}</div>
              </div>
            </div>
          )}
        </GlassCard>

        {/* Extracted IP Records Table */}
        <GlassCard className="p-5">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
            <h2 className="text-sm font-bold text-[#142B4A]">
              Extracted Email Header IPs ({filteredRecords.length})
            </h2>
            <div className="flex flex-wrap gap-1.5">
              {[
                { id: "all", label: "All" },
                { id: "public", label: "Public" },
                { id: "private", label: "Private/Reserved" },
                { id: "resolved", label: "GeoIP Resolved" },
                { id: "unavailable", label: "Unavailable" },
              ].map((f) => (
                <button
                  key={f.id}
                  onClick={() => setFilter(f.id)}
                  className={`rounded-lg px-2.5 py-1 text-[11px] font-semibold transition ${
                    filter === f.id
                      ? "bg-[#2563EB] text-white"
                      : "bg-[#F8FAFF] text-[#475569] border border-[#DCE6F5] hover:text-[#142B4A]"
                  }`}
                >
                  {f.label}
                </button>
              ))}
            </div>
          </div>

          {loading ? (
            <div className="py-12 text-center text-xs text-[#475569]">Loading IP records...</div>
          ) : filteredRecords.length === 0 ? (
            <div className="py-10 text-center text-xs text-[#475569]">
              <ShieldAlert className="mx-auto mb-2 h-5 w-5 text-slate-400" />
              No IP intelligence records match this filter.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[#DCE6F5] text-[11px] font-bold uppercase text-[#475569]">
                  <tr>
                    <th className="py-2.5 pr-4">IP Address</th>
                    <th className="py-2.5 pr-4">Source Header</th>
                    <th className="py-2.5 pr-4">Status / Scope</th>
                    <th className="py-2.5 pr-4">Approx. Location</th>
                    <th className="py-2.5 pr-4">ISP / Coords</th>
                    <th className="py-2.5">Case &amp; Verdict</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#DCE6F5]">
                  {filteredRecords.map((rec) => (
                    <tr
                      key={rec.id}
                      onClick={() => setSelectedId(rec.id)}
                      className="cursor-pointer transition hover:bg-[#EAF2FF]/60"
                    >
                      <td className="py-3 pr-4 font-mono font-bold text-[#142B4A]">
                        {rec.ip_address}
                      </td>
                      <td className="py-3 pr-4 text-[#475569]">{rec.source_header}</td>
                      <td className="py-3 pr-4">
                        <span
                          className={`rounded px-2 py-0.5 text-[10px] font-semibold ${
                            rec.lookup_status === "resolved"
                              ? "bg-[#16A34A]/10 text-[#16A34A]"
                              : rec.is_public
                              ? "bg-[#F59E0B]/15 text-[#B45309]"
                              : "bg-[#EAF2FF] text-[#475569]"
                          }`}
                        >
                          {rec.is_public ? "Public" : "Private/Reserved"} • {rec.lookup_status}
                        </span>
                      </td>
                      <td className="py-3 pr-4 font-medium text-[#142B4A]">
                        {rec.lookup_status === "resolved"
                          ? [rec.city, rec.region, rec.country].filter(Boolean).join(", ") ||
                            "Location Not Available"
                          : "Location Not Available"}
                      </td>
                      <td className="py-3 pr-4 text-[11px] text-[#475569]">
                        {rec.lookup_status === "resolved" ? (
                          <div>
                            <div className="font-medium text-[#142B4A]">
                              {rec.isp || "Unknown ISP"}
                            </div>
                            {rec.latitude != null && (
                              <div className="font-mono">
                                {rec.latitude.toFixed(3)}, {rec.longitude.toFixed(3)}
                              </div>
                            )}
                          </div>
                        ) : (
                          rec.lookup_message || "Location Not Available"
                        )}
                      </td>
                      <td className="py-3">
                        <div className="flex items-center gap-2">
                          <Link
                            to={`/forensics/${rec.investigation_id}`}
                            onClick={(e) => e.stopPropagation()}
                            className="font-mono text-[11px] font-semibold text-[#2563EB] hover:underline"
                          >
                            {rec.investigation_id}
                          </Link>
                          <RiskBadge classification={rec.classification} />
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
