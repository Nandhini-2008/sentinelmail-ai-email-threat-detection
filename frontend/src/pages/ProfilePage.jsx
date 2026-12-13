import { useEffect, useState } from "react";
import { Cpu, KeyRound, Save, UserCircle } from "lucide-react";
import apiClient from "../api/client";
import GlassCard from "../components/GlassCard";
import Layout from "../components/Layout";
import { useAuth } from "../context/AuthContext";

export default function ProfilePage() {
  const { user, setUser } = useAuth();
  const [fullName, setFullName] = useState(user?.full_name || "");
  const [organization, setOrganization] = useState(user?.organization || "");
  const [role, setRole] = useState(user?.role || "SOC Analyst");
  const [profileMsg, setProfileMsg] = useState("");
  const [profileErr, setProfileErr] = useState("");

  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [passMsg, setPassMsg] = useState("");
  const [passErr, setPassErr] = useState("");

  const [modelInfo, setModelInfo] = useState(null);

  useEffect(() => {
    if (user) {
      setFullName(user.full_name || "");
      setOrganization(user.organization || "");
      setRole(user.role || "SOC Analyst");
    }
  }, [user]);

  useEffect(() => {
    apiClient
      .get("/api/dashboard/model-info")
      .then((res) => setModelInfo(res.data))
      .catch(() => {});
  }, []);

  const handleProfileSave = async (e) => {
    e.preventDefault();
    setProfileMsg("");
    setProfileErr("");
    try {
      const res = await apiClient.put("/api/auth/profile", {
        full_name: fullName.trim(),
        organization: organization.trim() || null,
        role,
      });
      setUser(res.data);
      localStorage.setItem("sentinelmail_user", JSON.stringify(res.data));
      setProfileMsg("Profile updated successfully.");
    } catch (err) {
      setProfileErr(err.response?.data?.detail || "Failed to update profile.");
    }
  };

  const handlePasswordChange = async (e) => {
    e.preventDefault();
    setPassMsg("");
    setPassErr("");
    try {
      const res = await apiClient.put("/api/auth/password", {
        current_password: currentPassword,
        new_password: newPassword,
      });
      setPassMsg(res.data?.message || "Password updated.");
      setCurrentPassword("");
      setNewPassword("");
    } catch (err) {
      const detail = err.response?.data?.detail;
      setPassErr(Array.isArray(detail) ? detail[0]?.msg : detail || "Password update failed.");
    }
  };

  return (
    <Layout
      title="Analyst Profile & Engine Diagnostics"
      subtitle="Account management and transparent AI/ML detection model evaluation metrics"
    >
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <GlassCard className="p-6">
          <div className="mb-4 flex items-center gap-2">
            <UserCircle className="h-4 w-4 text-[#2563EB]" />
            <h2 className="text-sm font-bold text-[#142B4A]">Analyst Profile</h2>
          </div>
          <form onSubmit={handleProfileSave} className="space-y-4">
            <div>
              <label className="mb-1 block text-xs font-medium text-[#475569]">
                Email (Read-only)
              </label>
              <input
                type="text"
                disabled
                value={user?.email || ""}
                className="w-full rounded-lg border border-[#DCE6F5] bg-[#EAF2FF]/60 px-3 py-2 text-xs text-[#475569]"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-semibold text-[#142B4A]">Full Name</label>
              <input
                type="text"
                required
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                className="w-full rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] px-3 py-2 text-xs text-[#142B4A] focus:border-[#2563EB] focus:bg-white focus:outline-none"
              />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="mb-1 block text-xs font-semibold text-[#142B4A]">
                  Organization
                </label>
                <input
                  type="text"
                  value={organization}
                  onChange={(e) => setOrganization(e.target.value)}
                  className="w-full rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] px-3 py-2 text-xs text-[#142B4A] focus:border-[#2563EB] focus:bg-white focus:outline-none"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-semibold text-[#142B4A]">Role</label>
                <select
                  value={role}
                  onChange={(e) => setRole(e.target.value)}
                  className="w-full rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] px-3 py-2 text-xs text-[#142B4A] focus:border-[#2563EB] focus:bg-white focus:outline-none"
                >
                  <option value="SOC Analyst">SOC Analyst</option>
                  <option value="Incident Responder">Incident Responder</option>
                  <option value="Threat Hunter">Threat Hunter</option>
                  <option value="Security Engineer">Security Engineer</option>
                </select>
              </div>
            </div>
            {profileMsg && <p className="text-xs font-medium text-[#16A34A]">{profileMsg}</p>}
            {profileErr && <p className="text-xs font-medium text-[#DC2626]">{profileErr}</p>}
            <button
              type="submit"
              className="inline-flex items-center gap-2 rounded-lg bg-[#2563EB] px-4 py-2 text-xs font-semibold text-white shadow-sm hover:bg-[#1D4ED8]"
            >
              <Save className="h-3.5 w-3.5" /> Save Profile
            </button>
          </form>
        </GlassCard>

        <GlassCard className="p-6">
          <div className="mb-4 flex items-center gap-2">
            <KeyRound className="h-4 w-4 text-[#102A56]" />
            <h2 className="text-sm font-bold text-[#142B4A]">Change Password</h2>
          </div>
          <form onSubmit={handlePasswordChange} className="space-y-4">
            <div>
              <label className="mb-1 block text-xs font-semibold text-[#142B4A]">
                Current Password
              </label>
              <input
                type="password"
                required
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                className="w-full rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] px-3 py-2 text-xs text-[#142B4A] focus:border-[#2563EB] focus:bg-white focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-semibold text-[#142B4A]">
                New Password (min 8 chars, letters + numbers)
              </label>
              <input
                type="password"
                required
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                className="w-full rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] px-3 py-2 text-xs text-[#142B4A] focus:border-[#2563EB] focus:bg-white focus:outline-none"
              />
            </div>
            {passMsg && <p className="text-xs font-medium text-[#16A34A]">{passMsg}</p>}
            {passErr && <p className="text-xs font-medium text-[#DC2626]">{passErr}</p>}
            <button
              type="submit"
              className="rounded-lg bg-[#102A56] px-4 py-2 text-xs font-semibold text-white shadow-sm hover:bg-[#142B4A]"
            >
              Update Password
            </button>
          </form>
        </GlassCard>

        <GlassCard className="p-6 lg:col-span-2">
          <div className="mb-4 flex items-center gap-2">
            <Cpu className="h-4 w-4 text-[#2563EB]" />
            <h2 className="text-sm font-bold text-[#142B4A]">
              Detection Engine &amp; Scikit-learn Model Evaluation
            </h2>
          </div>
          {modelInfo?.model_name ? (
            <div className="space-y-4 text-xs">
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-5">
                <div className="rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] p-3">
                  <div className="text-[10px] font-medium text-[#475569]">Held-Out Accuracy</div>
                  <div className="mt-1 font-mono text-lg font-bold text-[#16A34A]">
                    {(modelInfo.held_out_accuracy * 100).toFixed(1)}%
                  </div>
                </div>
                <div className="rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] p-3">
                  <div className="text-[10px] font-medium text-[#475569]">Precision / Recall</div>
                  <div className="mt-1 font-mono text-lg font-bold text-[#2563EB]">
                    {(modelInfo.held_out_precision * 100).toFixed(0)}% /{" "}
                    {(modelInfo.held_out_recall * 100).toFixed(0)}%
                  </div>
                </div>
                <div className="rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] p-3">
                  <div className="text-[10px] font-medium text-[#475569]">Held-Out F1</div>
                  <div className="mt-1 font-mono text-lg font-bold text-[#142B4A]">
                    {modelInfo.held_out_f1}
                  </div>
                </div>
                <div className="rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] p-3">
                  <div className="text-[10px] font-medium text-[#475569]">5-Fold CV F1</div>
                  <div className="mt-1 font-mono text-lg font-bold text-[#102A56]">
                    {modelInfo.cv_5fold_f1_mean}
                  </div>
                </div>
                <div className="rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] p-3">
                  <div className="text-[10px] font-medium text-[#475569]">Corpus Split</div>
                  <div className="mt-1 font-mono text-sm font-bold text-[#142B4A]">
                    {modelInfo.train_split_size} / {modelInfo.test_split_size} (
                    {modelInfo.total_samples})
                  </div>
                </div>
              </div>
              <p className="rounded-lg border border-[#DCE6F5] bg-[#EAF2FF] p-3 text-[#475569]">
                <strong className="text-[#142B4A]">{modelInfo.model_name}: </strong>
                {modelInfo.scope_note}
              </p>
            </div>
          ) : (
            <p className="text-xs text-[#475569]">
              Model telemetry unavailable. Heuristic detection engine remains active.
            </p>
          )}
        </GlassCard>
      </div>
    </Layout>
  );
}
