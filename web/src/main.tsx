// SPDX-License-Identifier: MIT-0
/**
 * Entry point: capture the local token, read `/local-config`, then mount the app.
 *
 * The order matters. `captureLocalToken()` runs before the first render *and* before the first
 * request, so (a) no request is ever sent unauthenticated and (b) the token-bearing URL is
 * replaced before anything can observe it. If there is no token this module renders an
 * explanatory screen and stops — it does not poll, retry, or fire a single `/api` call, because
 * an unauthenticated request loop against a local listener is just noise in someone's terminal.
 */
import { StrictMode, type JSX } from 'react';
import { createRoot, type Root } from 'react-dom/client';

import { App } from './App';
import { ForgeApi, loadLocalConfig } from './api';
import { captureLocalToken } from './localToken';
import './styles.css';

/** No `?t=` in the URL: the page was reloaded, bookmarked, or opened by hand. */
function NoToken(): JSX.Element {
  return (
    <main className="fatal" role="alert">
      <h1> {/* nosemgrep: jsx-not-internationalized */}
        agent<span className="brand-dim">-forge</span>
      </h1>
      <p className="lede"> {/* nosemgrep: jsx-not-internationalized */}
        This dashboard needs a launch token, and this page does not have one.
      </p>
      <p> {/* nosemgrep: jsx-not-internationalized */}
        Open it with the CLI, which starts the local signing proxy and opens the browser with a
        fresh token:
      </p>
      <pre>forge dashboard --stage dev</pre> {/* nosemgrep: jsx-not-internationalized */}
      <p className="muted"> {/* nosemgrep: jsx-not-internationalized */}
        The token is minted per launch and kept in memory only, so it is gone after a reload or a
        bookmark — by design. Run the command again rather than looking for a saved session.
      </p>
    </main>
  );
}

/** The proxy is unreachable, or answered something unusable. */
function Fatal({ message }: { message: string }): JSX.Element {
  return (
    <main className="fatal" role="alert">
      <h1> {/* nosemgrep: jsx-not-internationalized */}
        agent<span className="brand-dim">-forge</span>
      </h1>
      <p className="lede">The dashboard could not start.</p> {/* nosemgrep: jsx-not-internationalized */}
      <pre>{message}</pre>
      <p className="muted"> {/* nosemgrep: jsx-not-internationalized */}
        Check that <code>forge dashboard</code> is still running in the terminal that opened this {/* nosemgrep: jsx-not-internationalized */}
        page, and that its stage still has an <code>api-url</code> parameter in SSM. {/* nosemgrep: jsx-not-internationalized */}
      </p>
    </main>
  );
}

async function bootstrap(root: Root): Promise<void> {
  if (captureLocalToken() === null) {
    root.render(<NoToken />);
    return;
  }

  const config = await loadLocalConfig();
  root.render(
    <StrictMode>
      <App api={new ForgeApi()} config={config} />
    </StrictMode>,
  );
}

const container = document.getElementById('root');
if (container === null) {
  throw new Error('index.html is missing #root');
}
const root = createRoot(container);
bootstrap(root).catch((cause: unknown) => {
  root.render(<Fatal message={cause instanceof Error ? cause.message : String(cause)} />);
});
