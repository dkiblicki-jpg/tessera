import { loadLocalKmsFromFiles } from '../src/identity/local-kms-file.js';
import { FederationService } from '../src/federation/service.js';
import { createPostgresSql } from '../src/postgres.js';

function required(name: string): string {
  const value = process.env[name];
  if (value === undefined || value.trim() === '') {
    throw new Error(`missing required environment variable: ${name}`);
  }
  return value;
}

const action = process.argv[2];
const peerDomain = process.argv[3];
if (
  action === undefined ||
  peerDomain === undefined ||
  !['add', 'rediscover', 'allow', 'block'].includes(action)
) {
  process.stderr.write(
    'usage: pnpm federation:peer add|rediscover|allow|block PEER_DOMAIN\n',
  );
  process.exit(1);
}

const keys = loadLocalKmsFromFiles({
  masterKeyPath: required('LOCAL_KMS_MASTER_KEY_FILE'),
  jwtPrivateKeyPath: required('LOCAL_KMS_FEDERATION_PRIVATE_KEY_FILE'),
  fieldKeyId: required('LOCAL_KMS_FIELD_KEY_ID'),
  hmacKeyId: required('LOCAL_KMS_HMAC_KEY_ID'),
  signingKeyId: required('LOCAL_KMS_FEDERATION_SIGNING_KEY_ID'),
});
const sql = createPostgresSql(required('DATABASE_URL'));
const federation = new FederationService({
  sql,
  keys,
  ownDomain: required('AUTH_RP_ID'),
});

try {
  const peer =
    action === 'add'
      ? await federation.addPeer(peerDomain)
      : action === 'rediscover'
        ? await federation.rediscoverPeer(peerDomain)
        : await federation.setPeerAllowed(peerDomain, action === 'allow');
  process.stdout.write(`${JSON.stringify(peer)}\n`);
} catch (error) {
  process.stderr.write(
    `${error instanceof Error ? error.message : 'federation_peer_failed'}\n`,
  );
  process.exitCode = 1;
} finally {
  await sql.close();
}
