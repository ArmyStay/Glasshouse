// Run on a Windows guest with Node installed, then capture a memory image.
// Keep the parent and child alive so windows.handles can inspect both ends.
const { spawn } = require('child_process');
const duration = Number(process.argv[2] || 120);
if (!Number.isFinite(duration) || duration < 10 || duration > 3600)
  throw new Error('duration must be between 10 and 3600 seconds');
const child = spawn(process.execPath, ['-e', 'setInterval(()=>{}, 1000)'], {
  stdio: ['pipe', 'pipe', 'pipe'],
});
child.once('spawn', () => {
  console.log(`parent PID=${process.pid}; child PID=${child.pid}; duration=${duration}s`);
  console.log('Capture RAM now; compare both PIDs with windows.handles output.');
});
child.on('error', e => { console.error(e); process.exitCode = 1; });
setTimeout(() => { child.kill(); }, duration * 1000);
