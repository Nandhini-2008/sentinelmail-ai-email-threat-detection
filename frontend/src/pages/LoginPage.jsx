import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Eye, EyeOff, Lock, Mail, Shield, AlertCircle } from "lucide-react";
import { useAuth } from "../context/AuthContext";

export default function LoginPage() {
  const { login } = useAuth();
  const navigate = useNavigate();

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [showPass, setShowPass] = useState(false);
  const [error, setError] = useState("");
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");
    if (!email.trim() || !password) {
      setError("Please enter both your email address and password.");
      return;
    }
    setSubmitting(true);
    try {
      await login(email.trim(), password);
      navigate("/");
    } catch (err) {
      setError(err.response?.data?.detail || "Authentication failed. Check your credentials.");
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="flex min-h-screen items-center justify-center bg-[#EAF2FF] px-4 py-12">
      <div className="w-full max-w-md">
        <div className="mb-8 text-center">
          <div className="mx-auto mb-4 flex h-14 w-14 items-center justify-center rounded-2xl bg-[#102A56] shadow-lg shadow-blue-900/20">
            <Shield className="h-7 w-7 text-white" />
          </div>
          <h1 className="text-2xl font-bold tracking-tight text-[#142B4A]">SENTINELMAIL SOC</h1>
          <p className="mt-1 text-sm text-[#475569]">
            Email Threat Detection, GeoIP &amp; Forensic Intelligence
          </p>
        </div>

        <div className="glass-panel rounded-2xl p-7">
          <h2 className="text-lg font-bold text-[#142B4A]">Analyst Sign In</h2>
          <p className="mt-1 text-xs text-[#475569]">
            Authenticate to access your isolated threat telemetry and forensic cases.
          </p>

          {error && (
            <div className="mt-4 flex items-start gap-2.5 rounded-lg border border-[#DC2626]/30 bg-[#DC2626]/10 px-3.5 py-2.5 text-xs text-[#DC2626]">
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-[#DC2626]" />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="mt-5 space-y-4">
            <div>
              <label className="mb-1.5 block text-xs font-semibold text-[#142B4A]">
                Email Address
              </label>
              <div className="relative">
                <Mail className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="analyst@organization.com"
                  className="w-full rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] py-2 pl-9 pr-3 text-sm text-[#142B4A] placeholder-slate-400 focus:border-[#2563EB] focus:bg-white focus:outline-none focus:ring-2 focus:ring-[#2563EB]/15"
                />
              </div>
            </div>

            <div>
              <label className="mb-1.5 block text-xs font-semibold text-[#142B4A]">Password</label>
              <div className="relative">
                <Lock className="pointer-events-none absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
                <input
                  type={showPass ? "text" : "password"}
                  required
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="Enter your password"
                  className="w-full rounded-lg border border-[#DCE6F5] bg-[#F8FAFF] py-2 pl-9 pr-10 text-sm text-[#142B4A] placeholder-slate-400 focus:border-[#2563EB] focus:bg-white focus:outline-none focus:ring-2 focus:ring-[#2563EB]/15"
                />
                <button
                  type="button"
                  onClick={() => setShowPass((v) => !v)}
                  className="absolute right-2.5 top-2.5 text-slate-400 hover:text-[#142B4A]"
                  aria-label="Toggle password visibility"
                >
                  {showPass ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                </button>
              </div>
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="w-full rounded-lg bg-[#2563EB] py-2.5 text-sm font-semibold text-white shadow-md shadow-blue-600/20 transition hover:bg-[#1D4ED8] disabled:opacity-50"
            >
              {submitting ? "Authenticating..." : "Sign In to SOC Console"}
            </button>
          </form>

          <p className="mt-5 text-center text-xs text-[#475569]">
            Need an analyst account?{" "}
            <Link to="/register" className="font-semibold text-[#2563EB] hover:underline">
              Register Analyst Access
            </Link>
          </p>
        </div>
      </div>
    </div>
  );
}
