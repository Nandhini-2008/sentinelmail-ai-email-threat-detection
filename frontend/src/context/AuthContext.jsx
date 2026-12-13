import { createContext, useCallback, useContext, useEffect, useState } from "react";
import apiClient from "../api/client";

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser] = useState(() => {
    try {
      const saved = localStorage.getItem("sentinelmail_user");
      return saved ? JSON.parse(saved) : null;
    } catch {
      return null;
    }
  });
  const [token, setToken] = useState(() => localStorage.getItem("sentinelmail_token"));
  const [loading, setLoading] = useState(Boolean(localStorage.getItem("sentinelmail_token")));

  const refreshProfile = useCallback(async () => {
    const activeToken = localStorage.getItem("sentinelmail_token");
    if (!activeToken) {
      setUser(null);
      setLoading(false);
      return;
    }
    try {
      const res = await apiClient.get("/api/auth/me");
      setUser(res.data);
      localStorage.setItem("sentinelmail_user", JSON.stringify(res.data));
    } catch {
      localStorage.removeItem("sentinelmail_token");
      localStorage.removeItem("sentinelmail_user");
      setToken(null);
      setUser(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    refreshProfile();
  }, [refreshProfile]);

  const login = async (email, password) => {
    const res = await apiClient.post("/api/auth/login", { email, password });
    const { access_token, user: userData } = res.data;
    localStorage.setItem("sentinelmail_token", access_token);
    localStorage.setItem("sentinelmail_user", JSON.stringify(userData));
    setToken(access_token);
    setUser(userData);
    return userData;
  };

  const register = async (payload) => {
    const res = await apiClient.post("/api/auth/register", payload);
    const { access_token, user: userData } = res.data;
    localStorage.setItem("sentinelmail_token", access_token);
    localStorage.setItem("sentinelmail_user", JSON.stringify(userData));
    setToken(access_token);
    setUser(userData);
    return userData;
  };

  const logout = () => {
    localStorage.removeItem("sentinelmail_token");
    localStorage.removeItem("sentinelmail_user");
    setToken(null);
    setUser(null);
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        token,
        loading,
        isAuthenticated: Boolean(token && user),
        login,
        register,
        logout,
        refreshProfile,
        setUser,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used within AuthProvider");
  }
  return ctx;
}
