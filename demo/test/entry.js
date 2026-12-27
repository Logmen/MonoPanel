// Воркер демо для теста: код, среда и библиотека контейнеров настоящие, поддельный — только
// сам контейнер. Он помнит, сколько раз его запускали, и отвечает вместо панели.
import worker, { DemoPanel as Demo } from '../src/worker.js';

// last — контейнер останавливается сразу после того, как на вопрос «работает?» ответили «да».
const seen = { starts: 0, running: new Set(), last: false };

export class DemoPanel extends Demo {
  constructor(ctx, env) {
    const id = ctx.id.toString();
    let stopped = () => {};
    const stop = () => {
      seen.running.delete(id);
      stopped();
    };
    Object.defineProperty(ctx, 'container', {
      value: {
        get running() {
          const running = seen.running.has(id);
          if (running && seen.last) stop();
          return running;
        },
        start() {
          seen.starts++;
          seen.running.add(id);
        },
        async destroy() {
          stop();
        },
        signal: stop,
        monitor: () => new Promise((resolve) => (stopped = resolve)),
        getTcpPort: () => ({
          fetch: async (url) => {
            if (!seen.running.has(id)) throw new Error('the container is not running, consider calling start()');
            const path = new URL(typeof url === 'string' ? url : url.url).pathname;
            if (path === '/dies') {
              stop();
              throw new Error('Network connection lost.');
            }
            if (path.startsWith('/api/')) return Response.json({ panel: true });
            return new Response('<html><body>panel</body></html>', { headers: { 'Content-Type': 'text/html' } });
          }
        })
      }
    });
    super(ctx, env);
  }
}

export default {
  async fetch(request, env) {
    const { pathname } = new URL(request.url);
    if (pathname === '/__seen') return Response.json({ starts: seen.starts, running: [...seen.running] });
    if (pathname === '/__stop') {
      seen.running.clear();
      seen.last = false;
      return new Response('ok');
    }
    if (pathname === '/__last') {
      seen.last = true;
      return new Response('ok');
    }
    return worker.fetch(request, env);
  }
};
