import { startMockCorpPortal } from './index.js';

const port = Number(process.env.MOCK_PORTAL_PORT ?? 4900);
const handle = await startMockCorpPortal({ port });
console.log(`NovaDesk Mock Enterprise Portal running at ${handle.baseUrl}`);
console.log(`  Credentials: ${handle.credentials.username} / ${handle.credentials.password}`);
console.log(`  HMAC Secret: ${handle.hmacSecret}`);
