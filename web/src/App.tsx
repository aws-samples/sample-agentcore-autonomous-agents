// SPDX-License-Identifier: MIT-0
/**
 * App shell: the header, the three views of CONTRACT §8, and a 60-line router.
 *
 * Routing is hand-rolled on the History API because there are three routes. `forge dashboard`
 * serves `index.html` for any non-asset path (§8.1), so these paths survive a reload of the
 * board or of a job — the token does not, which is why a reload lands on the explanatory screen
 * in `main.tsx` rather than on a broken view. Links are real `<a href>` elements with an
 * intercepted click, so middle-click, copy-link and screen-reader navigation keep working.
 *
 * There is no sign-in or sign-out control, and no user identity to show: the proxy signs with
 * whatever AWS credentials the operator's shell already has, so "who am I" is answered by
 * `aws sts get-caller-identity`, not by this header.
 */
import { useCallback, useEffect, useState, type JSX, type MouseEvent } from 'react';

import type { ForgeApi, LocalConfig } from './api';
import { Board } from './views/Board';
import { Insights } from './views/Insights';
import { JobDetail } from './views/JobDetail';

export interface AppProps {
  api: ForgeApi;
  config: LocalConfig;
}

type Route = { view: 'board' } | { view: 'job'; jobId: string } | { view: 'insights' };

const JOB_PATH = /^\/jobs\/([A-Za-z0-9-]+)\/?$/;

export function parseRoute(pathname: string): Route {
  const job = JOB_PATH.exec(pathname);
  if (job?.[1]) {
    return { view: 'job', jobId: job[1] };
  }
  if (pathname.startsWith('/insights')) {
    return { view: 'insights' };
  }
  return { view: 'board' };
}

export function App({ api, config }: AppProps): JSX.Element {
  const [route, setRoute] = useState<Route>(() => parseRoute(window.location.pathname));

  useEffect(() => {
    const onPopState = (): void => setRoute(parseRoute(window.location.pathname));
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  const navigate = useCallback((path: string): void => {
    if (path !== window.location.pathname) {
      window.history.pushState(null, '', path);
    }
    setRoute(parseRoute(path));
    window.scrollTo(0, 0);
  }, []);

  return (
    <>
      <header className="app-header">
        <a className="brand" href="/" onClick={linkHandler(navigate, '/')}> {/* nosemgrep: jsx-not-internationalized */}
          agent<span className="brand-dim">-forge</span>
        </a>
        <span className="stage-badge" title={`${config.app} · ${config.region}`}>
          {config.stage}
        </span>
        <nav aria-label="Views">
          <NavLink
            href="/"
            label="Board"
            current={route.view === 'board' || route.view === 'job'}
            navigate={navigate}
          />
          <NavLink
            href="/insights"
            label="Insights"
            current={route.view === 'insights'}
            navigate={navigate}
          />
        </nav>
        <div className="header-end">
          <span
            className="local-badge"
            title={`Signed locally by \`forge dashboard\` and forwarded to ${config.apiUrl}`}
          >
            <span aria-hidden="true" className="glyph">
              ⌂
            </span>
            local proxy
          </span>
        </div>
      </header>

      <main>
        {route.view === 'board' && <Board api={api} navigate={navigate} />}
        {route.view === 'job' && (
          <JobDetail api={api} jobId={route.jobId} navigate={navigate} key={route.jobId} />
        )}
        {route.view === 'insights' && <Insights api={api} />}
      </main>
    </>
  );
}

function NavLink({
  href,
  label,
  current,
  navigate,
}: {
  href: string;
  label: string;
  current: boolean;
  navigate: (path: string) => void;
}): JSX.Element {
  return (
    <a
      href={href}
      className={current ? 'nav-link current' : 'nav-link'}
      aria-current={current ? 'page' : undefined}
      onClick={linkHandler(navigate, href)}
    >
      {label}
    </a>
  );
}

/** Intercept a left click without a modifier; let the browser handle everything else. */
function linkHandler(
  navigate: (path: string) => void,
  href: string,
): (event: MouseEvent<HTMLAnchorElement>) => void {
  return (event) => {
    if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) {
      return;
    }
    event.preventDefault();
    navigate(href);
  };
}
