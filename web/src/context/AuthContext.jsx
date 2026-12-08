import { useCallback, useEffect, useState } from 'react';
import {
  fetchMe,
  loginUser,
  logoutUser,
  setUnauthorizedHandler,
  signupUser,
  updateUserProfile,
} from '../api';
import { AuthContext, useTheme } from './hooks';

export function AuthProvider({ children }) {
  const [user, setUser] = useState(null);
  const [authLoading, setAuthLoading] = useState(true);
  const [sessionNotice, setSessionNotice] = useState('');
  const { setTheme } = useTheme();

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setUser(null);
      setSessionNotice('Your session expired or was signed out. Please sign in to continue.');
    });
    return () => setUnauthorizedHandler(null);
  }, []);

  useEffect(() => {
    let cancelled = false;
    fetchMe()
      .then((res) => {
        if (!cancelled && res?.user) {
          setUser(res.user);
          if (res.user.theme_preference) {
            setTheme(res.user.theme_preference);
          }
        }
      })
      .catch(() => {
        if (!cancelled) setUser(null);
      })
      .finally(() => {
        if (!cancelled) setAuthLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [setTheme]);

  const login = useCallback(
    async (credentials) => {
      const res = await loginUser(credentials);
      setSessionNotice('');
      setUser(res.user);
      if (res.user?.theme_preference) {
        setTheme(res.user.theme_preference);
      }
      return res;
    },
    [setTheme]
  );

  const signup = useCallback(
    async (payload) => {
      const res = await signupUser(payload);
      setSessionNotice('');
      setUser(res.user);
      return res;
    },
    []
  );

  const logout = useCallback(async () => {
    try {
      await logoutUser();
    } finally {
      setUser(null);
      setSessionNotice('');
    }
  }, []);

  const saveProfile = useCallback(
    async (updates) => {
      const res = await updateUserProfile(updates);
      setUser(res.user);
      if (res.user?.theme_preference) {
        setTheme(res.user.theme_preference);
      }
      return res.user;
    },
    [setTheme]
  );

  return (
    <AuthContext.Provider
      value={{
        user,
        authLoading,
        sessionNotice,
        clearSessionNotice: () => setSessionNotice(''),
        login,
        signup,
        logout,
        saveProfile,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}
