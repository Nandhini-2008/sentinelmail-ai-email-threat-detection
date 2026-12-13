import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { AlertCircle, Building2, Lock, Mail, Shield, User } from "lucide-react";
import { useAuth } from "../context/AuthContext";

export default function RegisterPage() {
  const { register } = useAuth();
  const navigate = useNavigate();

  const [form, setForm] = useState({
    full_name: "",
    email: "",
    organization: "",
    role: "SOC Analyst",
    password: "",
    confirmPassword: "",
  });
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const handleChange = (field) => (e) => {
    setForm((prev) => ({ ...prev, [field]: e.target.value }));
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");
    if (form.full_name.trim().length < 2) {
      setError("Full name must be at least 2 characters.");
      return;
    }
    if (form.password.length < 8 || !/[a-zA-Z]/.test(form.password) || !/\d/.test(form.password)) {
      setError("Password must be at least 8 characters and include both letters and numbers.");
      return;
    }
    if (form.password !== form.confirmPassword) {
      setError("Passwords do not match.");
      return;
    }

    setSubmitting(true);
    try {
      await register({
        full_name: form.full_name.trim(),
        email: form.email.trim(),
        password: form.password,
        organization: form.organization.trim() || null,
        role: form.role,
      });
      navigate("/");
    } catch (err) {
      const detail = err.response?.data?.detail;
      if (Array.isArray(detail)) {
        setError(detail[0]?.msg || "Validation failed.");
      } else {
        setError(detail || "Registration failed. Please review your details.");
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-[#EAF2FF] px-4 py-12">
      <div className="w-full max-w-md">
        <div className="mb-7 text-center">
          <div className="mx-auto mb-3 flex h-12 w-12 items-center justify-center rounded-2xl bg-[#102A56] shadow-lg shadow-blue-900/20">
            <Shield className="h-6 w-6 text-white" />
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-[#142B4A]">SENTINELMAIL SOC</h1>
          <p className="mt-1 text-xs text-[#475569]">Create your Threat Intelligence Analyst account</p>
        </div>

        <div className="glass-panel rounded-2xl p-7">
          <h2 className="text-lg font-bold text-[#142B4A]">Analyst Registration</h2>

          {error && (
            <div className="mt-4 flex items-start gap-2.5 rounded-lg border border-[#DC2626]/30 bg-[#DC2626]/10 px-3.5 py-2.5 text-xs text-[#DC2626]">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#DC2626]" />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="mt-4 space-y-3.5">
            <div>
              <label className="mb-1 block text-xs font-semibold text-[#142B4A]">Full Name</label>
              <div className="relative">
                <User className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
                <input
                  type="text"
                  required
                  value={form.full_name}
                  onChange={handleChange("full_name")}
                  placeholder="Alex Rivera"
                  className="w-full rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] py-2 pl-9 pr-3 text-sm text-[#142B4A] placeholder-slate-400 focus:border-[#2563EB] focus:bg-white focus:outline-none"
                />
              </div>
            </div>

            <div>
              <label className="mb-1 block text-xs font-semibold text-[#142B4A]">Work Email</label>
              <div className="relative">
                <Mail className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
                <input
                  type="email"
                  required
                  value={form.email}
                  onChange={handleChange("email")}
                  placeholder="alex@company.com"
                  className="w-full rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] py-2 pl-9 pr-3 text-sm text-[#142B4A] placeholder-slate-400 focus:border-[#2563EB] focus:bg-white focus:outline-none"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <div>
                <label className="mb-1 block text-xs font-semibold text-[#142B4A]">
                  Organization (Optional)
                </label>
                <div className="relative">
                  <Building2 className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
                  <input
                    type="text"
                    value={form.organization}
                    onChange={handleChange("organization")}
                    placeholder="Acme SOC"
                    className="w-full rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] py-2 pl-9 pr-3 text-sm text-[#142B4A] placeholder-slate-400 focus:border-[#2563EB] focus:bg-white focus:outline-none"
                  />
                </div>
              </div>
              <div>
                <label className="mb-1 block text-xs font-semibold text-[#142B4A]">Role</label>
                <select
                  value={form.role}
                  onChange={handleChange("role")}
                  className="w-full rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] px-3 py-2 text-sm text-[#142B4A] focus:border-[#2563EB] focus:bg-white focus:outline-none"
                >
                  <option value="SOC Analyst">SOC Analyst</option>
                  <option value="Incident Responder">Incident Responder</option>
                  <option value="Threat Hunter">Threat Hunter</option>
                  <option value="Security Engineer">Security Engineer</option>
                </select>
              </div>
            </div>

            <div>
              <label className="mb-1 block text-xs font-semibold text-[#142B4A]">
                Password (min 8 chars, letters + numbers)
              </label>
              <div className="relative">
                <Lock className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
                <input
                  type="password"
                  required
                  value={form.password}
                  onChange={handleChange("password")}
                  placeholder="Create a strong password"
                  className="w-full rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] py-2 pl-9 pr-3 text-sm text-[#142B4A] placeholder-slate-400 focus:border-[#2563EB] focus:bg-white focus:outline-none"
                />
              </div>
            </div>

            <div>
              <label className="mb-1 block text-xs font-semibold text-[#142B4A]">
                Confirm Password
              </label>
              <div className="relative">
                <Lock className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
                <input
                  type="password"
                  required
                  value={form.confirmPassword}
                  onChange={handleChange("confirmPassword")}
                  placeholder="Repeat password"
                  className="w-full rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] py-2 pl-9 pr-3 text-sm text-[#142B4A] placeholder-slate-400 focus:border-[#2563EB] focus:bg-white focus:outline-none"
                />
              </div>
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="mt-1 w-full rounded-lg bg-[#2563EB] py-2.5 text-sm font-semibold text-white shadow-md shadow-blue-600/20 transition hover:bg-[#1D4ED8] disabled:opacity-50"
            >
              {submitting ? "Provisioning Account..." : "Create Analyst Account"}
            </button>
          </form>

          <p className="mt-5 text-center text-xs text-[#475569]">
            Already registered?{" "}
            <Link to="/login" className="font-semibold text-[#2563EB] hover:underline">
              Sign In
            </Link>
          </p>
        </div>
      </div>
    </div>
  );
}
