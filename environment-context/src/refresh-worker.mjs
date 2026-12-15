// Short-lived background refresh worker spawned detached by hook.mjs when cache is cold/due.
import { createCollector } from './collector.mjs';

async function main() {
  const force = process.argv.includes('--force');
  const collector = createCollector();
  await collector.refreshDue({ force, weather: true, system: true, timeoutMs: 18_000 });
}

main().catch(() => {
  process.exitCode = 0;
});
