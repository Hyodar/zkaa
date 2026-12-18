#!/usr/bin/env node
/**
 * Captures one fresh Google id_token bound to a new ephemeral key/nonce and
 * saves the request parameters for the prover campaign. No on-chain tx.
 *
 * Usage: GOOGLE_CLIENT_ID=... node scripts/capture_campaign.mjs
 */
import { createServer } from "node:http";
import { writeFileSync } from "node:fs";
import { Secp256k1Keypair } from "@mysten/sui/keypairs/secp256k1";
import { generateNonce, generateRandomness } from "@mysten/sui/zklogin";

const PORT = 8787;
const clientId = process.env.GOOGLE_CLIENT_ID;
if (!clientId) {
  console.error("GOOGLE_CLIENT_ID required");
  process.exit(1);
}

const keyPair = new Secp256k1Keypair();
const randomness = generateRandomness();
const expTimestamp = Math.floor(Date.now() / 1000) + 3600;
const nonce = generateNonce(keyPair.getPublicKey(), expTimestamp, randomness);
const pubkey = BigInt("0x" + Buffer.from(keyPair.getPublicKey().toSuiBytes()).toString("hex"));
const authUrl = `https://accounts.google.com/o/oauth2/v2/auth?client_id=${encodeURIComponent(clientId)}` +
  `&response_type=id_token&redirect_uri=${encodeURIComponent(`http://localhost:${PORT}/cb`)}&scope=openid` +
  `&nonce=${encodeURIComponent(nonce)}&prompt=select_account`;
console.log("URL:", authUrl);

const server = createServer((req, res) => {
  const url = new URL(req.url, `http://localhost:${PORT}`);
  if (url.pathname === "/capture") {
    const jwt = url.searchParams.get("id_token");
    if (!jwt) {
      res.writeHead(400).end("missing id_token");
      return;
    }
    writeFileSync("/tmp/campaign_params.json", JSON.stringify({
      jwt,
      pubkey: pubkey.toString(),
      expTimestamp,
      randomness: randomness.toString(),
      nonce,
    }, null, 2));
    console.log("captured /tmp/campaign_params.json");
    res.writeHead(200).end("ok");
    server.close(() => process.exit(0));
  } else if (url.pathname === "/cb") {
    res.writeHead(200, { "Content-Type": "text/html" });
    res.end(`<!doctype html><meta charset="utf-8"><h3>Capturing id_token...</h3><script>
const t = new URLSearchParams(window.location.hash.slice(1)).get("id_token");
if (t) fetch("/capture?id_token=" + encodeURIComponent(t)).then(() => { document.body.innerHTML = "<h3>Captured.</h3>"; });
else document.body.innerHTML = "<p>No id_token in URL.</p>";
</script>`);
  } else {
    res.writeHead(404).end();
  }
});
server.listen(PORT, () => console.log(`> callback listening on http://localhost:${PORT}/cb`));
