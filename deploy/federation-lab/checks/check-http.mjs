const host = process.argv[2];
if (host === undefined) {
  console.error('usage: node check-http.mjs HOST');
  process.exit(2);
}
const response = await fetch(`https://${host}/healthz`);
console.log(`${host} ${response.status} ${await response.text()}`);
