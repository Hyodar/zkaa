// Funcoes de packing/hash do SDK (replicadas, usando apenas @mysten/sui).
const { poseidonHash } = require('@mysten/sui/zklogin');
function convertBase(input, inputWidth, maxSize, outputWidth) {
  const bytes = [];
  for (const v of input) {
    let x = BigInt(v);
    const b = [];
    for (let i = 0; i < inputWidth/8; i++) { b.unshift(Number(x & 0xffn)); x >>= 8n; }
    bytes.push(...b);
  }
  const total = maxSize/8;
  const padded = new Array(total).fill(0);
  for (let i = 0; i < bytes.length && i < total; i++) padded[i] = bytes[i];
  // Chunk from the END (equivalent to fastcrypto rchunks+reverse / index.ts chunkArray):
  // the most-significant chunk keeps only its significant bits.
  const outByteWidth = outputWidth/8;
  const rev = [...padded].reverse();
  const chunks = [];
  for (let i = 0; i < Math.ceil(padded.length / outByteWidth); i++) {
    chunks.push(rev.slice(i*outByteWidth, (i+1)*outByteWidth).reverse());
  }
  return chunks.reverse().map((c) => {
    let v = 0n;
    for (const b of c) v = (v << 8n) | BigInt(b);
    return v;
  });
}
function asciiToBigIntArray(s, pad) {
  const arr = s.split('').map(c => BigInt(c.charCodeAt(0)));
  while (arr.length < pad) arr.push(0n);
  return arr;
}
function cumulativePoseidonHash(input) {
  let v = 0n;
  for (const el of input) v = poseidonHash([v, el]);
  return v;
}
function hashToField(input, inWidth, maxSize, packWidth) {
  return poseidonHash(convertBase(input, inWidth, maxSize, packWidth));
}
module.exports = { convertBase, asciiToBigIntArray, cumulativePoseidonHash, hashToField };
