# pqc-tls-check

> **AVISO / WARNING**
> Usar apenas em ativos próprios ou com autorização explícita.
> Use only on assets you own or are explicitly authorised to test.

## PORTUGUÊS

Script shell simples que verifica, por domínio (SNI), a postura TLS na borda da rede e grava a evidência num CSV com timestamp.

### O que verifica
- Que grupos híbridos pós-quânticos são aceites em TLS 1.3: `X25519MLKEM768`, `SecP256r1MLKEM768` e `SecP384r1MLKEM1024`
- O grupo clássico negociado (X25519, P-256, ...), para ver quem depende só de curvas elípticas
- Que versões de TLS são aceites (1.3, 1.2, 1.1, 1.0)
- Que ciphers legados de TLS 1.2 (famílias RSA/CBC, ECDHE com SHA1, 3DES) ainda são aceites
- Inventário do certificado: tipo e tamanho da chave pública (RSA-2048, EC-prime256v1, ED25519), algoritmo de assinatura, emissor e data de expiração (`notAfter`)

### Estados PQC (`pqc_status`)
- `PASS`: `X25519MLKEM768` é aceite
- `OTHER_HYBRID`: só outros grupos híbridos são aceites
- `FAIL`: o servidor responde mas não aceita nenhum grupo híbrido testado
- `UNTESTABLE`: o OpenSSL local não consegue oferecer nenhum dos grupos (precisa de 3.5+)
- `UNREACHABLE`: sem ligação TLS ao servidor

### Requisitos
- Bash, `openssl`, `timeout` (ou `gtimeout` no macOS), e `dig` ou `getent`
- **OpenSSL 3.5 ou superior** para o teste PQC. Com versões anteriores o resultado PQC não é fiável (o script avisa)

### Utilização
```bash
cp sites.example.txt sites.txt   # edit: one "<ip> <site_name>" or "<site_name>" per line
./pqc_check.sh sites.txt resultados.csv
# opcional: TIMEOUT=15 PORT=443 OPENSSL=/opt/openssl35/bin/openssl ./pqc_check.sh sites.txt
```

### Colunas do CSV
`ip, site, port, checked_at_utc, pqc_status, pqc_groups_accepted, pqc_groups_untestable, classical_group_negotiated, tls_versions_accepted, tls_versions_untestable, tls12_legacy_accepted, tls12_legacy_untestable, cert_pubkey, cert_sigalg, cert_issuer, cert_not_after`

### Notas importantes
- As colunas `*_untestable` listam grupos, versões ou ciphers que o OpenSSL local não consegue oferecer (por exemplo 3DES, TLS 1.0/1.1 ou grupos PQC em versões anteriores à 3.5). Nesses casos o resultado **não** significa que o servidor os rejeita. Para testar, usa um OpenSSL adequado.
- `FAIL` pode ser falta de suporte no servidor, mas também filtragem ou instabilidade de rede. Confirma manualmente antes de concluir.
- Os testes são sequenciais (cerca de 16 ligações por domínio). Ajusta `TIMEOUT` conforme necessário.
- O script verifica a troca de chaves e inventaria o certificado. Não verifica autenticação pós-quântica (assinaturas como ML-DSA), HTTP/3 (QUIC) nem outros protocolos além de TLS sobre TCP.
- `sites.txt` e `*.csv` estão no `.gitignore` para não publicares alvos nem resultados reais.

## ENGLISH

A simple shell script that checks, per domain (SNI), the TLS posture at the network edge and writes timestamped evidence to a CSV.

### What it checks
- Which post-quantum hybrid groups are accepted on TLS 1.3: `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`
- The classical group negotiated (X25519, P-256, ...), to see who relies only on elliptic curves
- Which TLS versions are accepted (1.3, 1.2, 1.1, 1.0)
- Which legacy TLS 1.2 ciphers are still accepted (RSA/CBC families, ECDHE with SHA1, 3DES)
- Certificate inventory: public key type and size (RSA-2048, EC-prime256v1, ED25519), signature algorithm, issuer and expiry date (`notAfter`)

### PQC statuses (`pqc_status`)
- `PASS`: `X25519MLKEM768` is accepted
- `OTHER_HYBRID`: only other hybrid groups are accepted
- `FAIL`: the server responds but accepts none of the hybrid groups tested
- `UNTESTABLE`: the local OpenSSL cannot offer any of the groups (needs 3.5+)
- `UNREACHABLE`: no TLS connection to the server

### Requirements
- Bash, `openssl`, `timeout` (or `gtimeout` on macOS), and `dig` or `getent`
- **OpenSSL 3.5 or later** for the PQC test. With older versions the PQC result is unreliable (the script warns you)

### Usage
```bash
cp sites.example.txt sites.txt   # edit: one "<ip> <site_name>" or "<site_name>" per line
./pqc_check.sh sites.txt results.csv
# optional: TIMEOUT=15 PORT=443 OPENSSL=/opt/openssl35/bin/openssl ./pqc_check.sh sites.txt
```

### CSV columns
`ip, site, port, checked_at_utc, pqc_status, pqc_groups_accepted, pqc_groups_untestable, classical_group_negotiated, tls_versions_accepted, tls_versions_untestable, tls12_legacy_accepted, tls12_legacy_untestable, cert_pubkey, cert_sigalg, cert_issuer, cert_not_after`

### Important notes
- The `*_untestable` columns list groups, versions or ciphers the local OpenSSL cannot offer (for example 3DES, TLS 1.0/1.1, or PQC groups on versions before 3.5). In those cases the result does **not** mean the server rejects them. To test them, use a suitable OpenSSL.
- `FAIL` can mean the server lacks support, but also network filtering or instability. Verify manually before concluding.
- Checks run sequentially (about 16 connections per domain). Tune `TIMEOUT` as needed.
- The script checks the key exchange and inventories the certificate. It does not check post-quantum authentication (signatures such as ML-DSA), HTTP/3 (QUIC) or protocols other than TLS over TCP.
- `sites.txt` and `*.csv` are in `.gitignore` so you don't publish real targets or results.
