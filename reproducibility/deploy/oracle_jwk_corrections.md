# Oracle JWK corrections (16/09/2026)

## Contexto
O `DeployL2.s.sol` registrava o modulus do Google sob o `issB64` que **o prover do
Sui realmente retorna** para o Google:
`yJpc3MiOiJodHRwczovL2FjY291bnRzLmdvb2dsZS5jb20iLC` (49 chars, sem padding — o
sub-string base64url do payload cortado na posição do claim `iss`; NÃO é um base64
"decorado" e não deve ser "corrigido"). O valor `ImlzcyI6Imh0dHBzOi8vYWNjb3VudHMuZ29vZ2xlLmNvbSIs`
do `sample.json` é apenas o formato usado no input sintético do circuito — o prover
nunca produz esse formato para o Google.

**Lições:** (1) o `issB64` do oracle deve ser obtido do prover real, não inferido;
(2) o script e2e usa o `issBase64Details.value` retornado pelo prover diretamente.

## Problema real
O `kid` original registrado (`bb43469594451820148b339c588aede305103919`) não está
mais ativo — o Google rotacionou os JWKS. Kids atuais (16/09/2026):
`943a3a5d7d919625a454e489b75c29adab57acba`, `f10f87405a979c1df36df26606734f33cd85c271`.

## Txs de correção (owner 0xCF202fc85A7199EE0B6D75DF18FC1ddF3a2eb4Ef)
Todas com `setModulus("yJpc3MiOiJodHRwczovL2FjY291bnRzLmdvb2dsZS5jb20iLC", kid, limbs16)`:

| Kid | Chain | Tx |
|---|---|---|
| `943a3a5d…` | Arbitrum | `0x7037cd4806dc94807b7f49ddf43d535eaaa3cc7045fb73e5ca6adc6a28f6be42` |
| `943a3a5d…` | Base | `0xe0b072eb2e3d94ecb2ad6ca7b2de8e2886e50fa1f5e5a6c95f5aec38c96ecf1a` |
| `f10f8740…` | Arbitrum | `0xe76520a840860f36691d9866372ffb636487bcabdb1064c72c978fb2b8b97a1b` |
| `f10f8740…` | Base | `0xedabf89c7f0208298cfd61b89dcd2af34863bd74af1b8cfa8babd8bc5a71277d` |

Verificado pós-correção: `getModulus(issB64Real, kid)` → `found=true` nas 4 combinações.

> Nota: txs anteriores com o valor `ImlzcyI6…` (issB64 "decorado") também foram
> enviadas mas são irrelevantes — o fluxo real usa o formato do prover (`yJp…`).

## Observações operacionais
- O **prover hosted** (`prover.mystenlabs.com/v1`) tem allowlist fixa de audiences
  (rejeitou o client_id de teste com `audience not supported`).
- O **prover-dev** (`prover-dev.mystenlabs.com/v1`) **aceitou** o client_id real.
- O prover Docker `mysten/zklogin:prover-stable` é amd64-only (rapidsnark AVX) —
  `Illegal instruction` em Apple Silicon; não usar neste host.
- O RPC público da Arbitrum não expõe `eth_sendTransaction` — o script e2e usa
  `signTransaction` + `eth_sendRawTransaction`.