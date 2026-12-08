import { useCallback, useEffect, useState } from 'react';

export function useRouter() {
  const [pathname, setPathname] = useState(() => window.location.pathname || '/');

  useEffect(() => {
    const onPop = () => setPathname(window.location.pathname || '/');
    window.addEventListener('popstate', onPop);
    return () => window.removeEventListener('popstate', onPop);
  }, []);

  const navigate = useCallback((to, { replace = false } = {}) => {
    const target = to.startsWith('/') ? to : `/${to}`;
    if (window.location.pathname === target) return;
    if (replace) {
      window.history.replaceState({}, '', target);
    } else {
      window.history.pushState({}, '', target);
    }
    setPathname(target);
    window.scrollTo({ top: 0, behavior: 'auto' });
  }, []);

  return { pathname, navigate };
}

export function matchRoute(pathname) {
  const clean = pathname === '/' ? '/' : pathname.replace(/\/+$/, '');
  if (clean === '/') return { page: 'landing' };
  if (clean === '/login') return { page: 'login' };
  if (clean === '/signup') return { page: 'signup' };
  if (clean === '/dashboard') return { page: 'dashboard' };
  if (clean === '/analyze') return { page: 'analyze' };
  if (clean === '/scans') return { page: 'scans' };
  if (clean === '/reports') return { page: 'reports' };
  if (clean === '/profile') return { page: 'profile' };
  if (clean === '/settings') return { page: 'settings' };

  const liveMatch = clean.match(/^\/scans\/([^/]+)\/live$/);
  if (liveMatch) return { page: 'live', scanId: decodeURIComponent(liveMatch[1]) };

  const scanMatch = clean.match(/^\/scans\/([^/]+)$/);
  if (scanMatch) return { page: 'scan-detail', scanId: decodeURIComponent(scanMatch[1]) };

  const reportMatch = clean.match(/^\/reports\/([^/]+)$/);
  if (reportMatch) return { page: 'report-detail', scanId: decodeURIComponent(reportMatch[1]) };

  return { page: 'not-found' };
}
