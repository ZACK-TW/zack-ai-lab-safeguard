// No fixture may inherit a real index, config, hook path, signing policy or audit log.
for (const key of Object.keys(process.env)) {
  if (/^GIT_/i.test(key)) delete process.env[key];
}
Object.assign(process.env, {
  GIT_CONFIG_GLOBAL: process.platform === 'win32' ? 'NUL' : '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_TERMINAL_PROMPT: '0',
  SAFEGUARD_NO_AUDIT: '1',
  SAFEGUARD_AUDIT: '1',
});
