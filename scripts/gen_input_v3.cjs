// Gera o input do circuito v3 (split + modulus_F) a partir do input.json do v1.
const { poseidonHash } = require('@mysten/sui/zklogin');
const { convertBase, cumulativePoseidonHash, hashToField, asciiToBigIntArray } = require('./sdk-gen.cjs');
const { readFileSync, writeFileSync } = require('fs');

const inp = JSON.parse(readFileSync('crypto/circuits/out/zk_login_compatibility/input.json'));
const PACK = 248;

// modulus como 16 limbs 128-bit -> convertBase para 248-bit (equivalente ao circuito HashToField(16,128,248))
const modulusF = hashToField(inp.modulus.map(BigInt), 128, 16*128, PACK);

const packedIss = convertBase(asciiToBigIntArray(inp.issuerBase64.replace(/\x00/g,''), 224), 8, 224*8, PACK);
const packedHdr = convertBase(asciiToBigIntArray(inp.headerBase64.replace(/\x00/g,''), 248), 8, 248*8, PACK);

const addrSeed = BigInt(inp.addressSeed) % 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
// h2 v3: chain com modulus_F (em vez de 16 limbs)
const h2v3 = cumulativePoseidonHash([
  BigInt(inp.ephemeralPublicKey1), BigInt(inp.ephemeralPublicKey2),
  addrSeed, BigInt(inp.maxEpoch),
  ...packedIss, BigInt(inp.indexMod4), ...packedHdr, modulusF,
]);
// h2_static: chain dos estaticos
const h2static = cumulativePoseidonHash([
  ...packedIss, BigInt(inp.indexMod4), ...packedHdr, modulusF,
]);

const v3 = {
  ...inp,
  addressSeed: (BigInt(inp.addressSeed) % 21888242871839275222246405745257275088548364400416034343698204186575808495617n).toString(),
  modulus: inp.modulus, // ainda 16 limbs (privado, para o h1)
  expectedAllInputsHash: inp.hash,
  expectedSimplePoseidonHash: h2v3.toString(),
  expectedStaticHash: h2static.toString(),
};
writeFileSync('crypto/circuits/out/v3modf/input_v3.json', JSON.stringify(v3, null, 2));
console.log('h2 v3 :', h2v3.toString().slice(0,30));
console.log('h2sta :', h2static.toString().slice(0,30));
console.log('input_v3.json escrito');
