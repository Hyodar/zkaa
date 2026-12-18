#!/usr/bin/env node
/**
 * Measures N fresh prover requests using the JWT from /tmp/campaign_params.json.
 * Each request uses a distinct random salt so the prover cannot serve a
 * token-level cached proof for the same request. Saves timing and proof
 * fingerprints to reproducibility/test_vectors/.
 *
 * Usage: node scripts/measure_campaign.mjs [n=30]
 */
import { readFileSync, writeFileSync, mkdirSync } from "node:fs";

const P = JSON.parse(readFileSync("/tmp/campaign_params.json", "utf8"));
const N = Number(process.argv[2] ?? 30);
const PROVER = process.env.PROVER_URL ?? "https://prover-dev.mystenlabs.com/v1";
const { randomBytes } = await import("node:crypto");
const saltBase = BigInt("0x" + randomBytes(16).toString("hex"));
const salts = Array.from({ length: N }, (_, i) => (saltBase + BigInt(i)).toString());

const GAP_MS = Number(process.env.GAP_MS ?? 5200);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const results = [];
for (let i = 0; i < N; i++) {
  if (i > 0) await sleep(GAP_MS);
  const t0 = process.hrtime.bigint();
  const res = await fetch(PROVER, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      jwt: P.jwt,
      extendedEphemeralPublicKey: P.pubkey,
      maxEpoch: P.expTimestamp,
      jwtRandomness: P.randomness,
      salt: salts[i],
      keyClaimName: "sub",
    }),
  });
  const text = await res.text();
  const dt = Number(process.hrtime.bigint() - t0) / 1e9;
  if (!res.ok) {
    console.error(`req ${i + 1} failed: ${res.status} ${text.slice(0, 160)}`);
    results.push({ index: i + 1, salt: salts[i], latency_s: Number(dt.toFixed(3)), ok: false, status: res.status });
    continue;
  }
  const body = JSON.parse(text);
  const fp = body?.proofPoints?.a?.[0]?.toString() ?? null;
  results.push({
    index: i + 1,
    salt: salts[i],
    latency_s: Number(dt.toFixed(3)),
    ok: true,
    proof_fingerprint: fp,
  });
  console.log(`req ${i + 1}/${N}: ${dt.toFixed(3)} s`);
}

const ok = results.filter((r) => r.ok);
const lat = ok.map((r) => r.latency_s).sort((a, b) => a - b);
const mean = (xs) => xs.reduce((a, b) => a + b, 0) / xs.length;
const q = (p) => lat[Math.min(lat.length - 1, Math.ceil(p * lat.length) - 1)];
const fps = new Set(ok.map((r) => r.proof_fingerprint));
const summary = {
  date: new Date().toISOString(),
  prover: PROVER,
  n_requested: N,
  n_ok: ok.length,
  unique_proof_fingerprints: fps.size,
  latency_mean_s: lat.length ? Number(mean(lat).toFixed(3)) : null,
  latency_median_s: lat.length ? Number(lat[Math.floor(lat.length / 2)].toFixed(3)) : null,
  latency_p95_s: lat.length ? Number(q(0.95).toFixed(3)) : null,
  latency_min_s: lat.length ? lat[0] : null,
  latency_max_s: lat.length ? lat[lat.length - 1] : null,
  results,
};
mkdirSync(new URL("../reproducibility/test_vectors", import.meta.url), { recursive: true });
const out = new URL(
  `../reproducibility/test_vectors/prover_campaign_${new Date().toISOString().replace(/[:.]/g, "-")}.json`,
  import.meta.url,
);
writeFileSync(out, JSON.stringify(summary, null, 2));
console.log("summary:", JSON.stringify({
  n_ok: summary.n_ok,
  unique: summary.unique_proof_fingerprints,
  mean: summary.latency_mean_s,
  p95: summary.latency_p95_s,
  min: summary.latency_min_s,
  max: summary.latency_max_s,
}));
console.log("saved:", out.pathname);
