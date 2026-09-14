import { generateKeyPairSync } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';

// Signing keys must survive container restarts — otherwise every redeploy
// invalidates tokens mid-flight and changes the discovery document's `kid`
// for no reason. Generated once, kept on the mounted data volume.
export function loadOrCreateJwks(path) {
  if (existsSync(path)) {
    return JSON.parse(readFileSync(path, 'utf8'));
  }
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = privateKey.export({ format: 'jwk' });
  jwk.kid = 'metroon-1';
  jwk.use = 'sig';
  jwk.alg = 'RS256';
  const jwks = { keys: [jwk] };
  writeFileSync(path, JSON.stringify(jwks), { mode: 0o600 });
  return jwks;
}
