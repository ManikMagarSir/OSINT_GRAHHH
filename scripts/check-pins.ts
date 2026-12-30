import 'dotenv/config';
import { scanFileForPinPlaceholders, validatePins } from '../src/gateway/config';

const envCheck = validatePins(process.env);
const composeHits = scanFileForPinPlaceholders('docker-compose.yml');

const errors: string[] = [...envCheck.errors];
if (composeHits.length > 0) {
  errors.push(`docker-compose.yml contains unresolved PIN_REQUIRED markers:\n  ${composeHits.join('\n  ')}`);
}

if (errors.length > 0) {
  console.error('PIN CHECK FAILED — refusing to start:');
  for (const err of errors) {
    console.error(`  - ${err}`);
  }
  process.exit(1);
}

console.log('PIN CHECK OK — all required image digests and commit SHAs are pinned.');
