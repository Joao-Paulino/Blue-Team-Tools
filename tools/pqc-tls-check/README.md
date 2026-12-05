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
- `TIMEOUT`: o servidor aceita TCP mas não responde ao TLS dentro de `TIMEOUT`, ou ficou lento a meio e os testes PQC não terminaram. O site é saltado e o script passa ao seguinte
- `NO_ADDRESS`: o site não tem endereço da família pedida em `IP_FAMILY` (por exemplo, sem registo AAAA). Não houve teste

### Requisitos
- Bash, `openssl`, `timeout` (ou `gtimeout` no macOS), e `dig` ou `getent`
- **OpenSSL 3.5 ou superior** para o teste PQC. Com versões anteriores o resultado PQC não é fiável (o script avisa)

### Utilização
```bash
cp sites.example.txt sites.txt   # edit: one "<ip> <site_name>" or "<site_name>" per line
./pqc_check.sh sites.txt resultados.csv
# opcional: TIMEOUT=15 PORT=443 OPENSSL=/opt/openssl35/bin/openssl ./pqc_check.sh sites.txt
# IPv4 e IPv6, uma linha de CSV por família:
IP_FAMILY=both ./pqc_check.sh sites.txt resultados.csv
```

### Sites lentos e limites de tempo
Cada sonda (DNS, TCP e cada `openssl s_client`) tem um limite rígido: recebe SIGTERM ao fim do tempo e SIGKILL 2 segundos depois, para nenhum site bloquear a execução.
- `TIMEOUT` (10): segundos por sonda TLS ou TCP
- `DNS_TIMEOUT` (5): segundos por consulta DNS (`dig` ou `getent`)
- `SITE_TIMEOUT` (120): tempo máximo gasto num endereço. Esgotado, os testes que faltam são saltados
- `MAX_PROBE_TIMEOUTS` (2): sondas que podem expirar num endereço antes de os restantes testes serem saltados

Se o primeiro handshake expira, o site fica `TIMEOUT` logo (uma sonda em vez de cerca de 16). Um teste que não terminou e não encontrou nada fica `skipped` na sua coluna; o que já foi encontrado antes do corte é registado. Os testes PQC correm primeiro, por serem o objetivo principal. Cada site mostra `[n/total]` ao começar e o tempo gasto no fim.

### IPv6
- Em `sites.txt`, o IP pode ser IPv4 ou IPv6, com ou sem parênteses retos: `2001:db8::10 www.example.com` ou `[2001:db8::10] www.example.com`
- Para linhas só com `<site_name>`, a variável `IP_FAMILY` escolhe que endereços DNS testar:
  - `auto` (por omissão): IPv4 se o site tiver registo A, senão IPv6. É o comportamento anterior, mas agora sites só com IPv6 também são testados
  - `4`: só IPv4 (registo A)
  - `6`: só IPv6 (registo AAAA)
  - `both`: testa IPv4 e IPv6 e escreve uma linha para cada. Útil porque o IPv6 é muitas vezes servido por outro balanceador ou CDN, com outra configuração TLS
- Com `4`, `6` ou `both`, uma família sem endereço gera uma linha `NO_ADDRESS` (com `ip` vazio), para o inventário mostrar quem não tem IPv6
- Endereços IPv4 mapeados (`::ffff:a.b.c.d`) que o `getent` devolve para sites só com IPv4 são ignorados, para não contar IPv4 como IPv6
- A máquina que corre o script precisa de conectividade IPv6 para testar IPv6. Sem ela, essas linhas ficam `UNREACHABLE`

### Testes
```bash
tests/test_ipv6.sh
tests/test_timeouts.sh   # precisa de python3
```
`test_ipv6.sh` testa a resolução IPv4/IPv6 com DNS simulado (sem rede) e corre o script contra servidores `openssl s_server` locais em `127.0.0.1` e, se a máquina tiver IPv6, em `::1`.
`test_timeouts.sh` simula servidores que aceitam TCP e nunca respondem, servidores que ficam lentos a meio, um `openssl` que ignora SIGTERM e um DNS que não responde, e verifica que o script termina sempre dentro do limite.

### Colunas do CSV
`ip, site, port, checked_at_utc, pqc_status, pqc_groups_accepted, pqc_groups_untestable, classical_group_negotiated, tls_versions_accepted, tls_versions_untestable, tls12_legacy_accepted, tls12_legacy_untestable, cert_pubkey, cert_sigalg, cert_issuer, cert_not_after, ip_family`

`ip_family` é `4`, `6` ou `unknown` (quando o próprio OpenSSL resolveu o nome). Fica no fim para não mudar a posição das colunas anteriores.

### Notas importantes
- As colunas `*_untestable` listam grupos, versões ou ciphers que o OpenSSL local não consegue oferecer (por exemplo 3DES, TLS 1.0/1.1 ou grupos PQC em versões anteriores à 3.5). Nesses casos o resultado **não** significa que o servidor os rejeita. Para testar, usa um OpenSSL adequado.
- `FAIL` pode ser falta de suporte no servidor, mas também filtragem ou instabilidade de rede. Confirma manualmente antes de concluir.
- Os testes são sequenciais (cerca de 16 ligações por domínio, o dobro com `IP_FAMILY=both`). No pior caso um endereço demora `SITE_TIMEOUT` mais um `TIMEOUT`.
- `.gitattributes` obriga os `*.sh` a terem fins de linha LF, mesmo num checkout em Windows. Se o teu checkout já tiver CRLF, apaga os `.sh` afetados e corre `git checkout -- .` depois do `git pull` (ou volta a clonar).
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
- `TIMEOUT`: the server accepts TCP but gives no TLS answer within `TIMEOUT`, or slowed down mid-scan before the PQC probes finished. The site is skipped and the script moves on
- `NO_ADDRESS`: the site has no address of the family requested in `IP_FAMILY` (for example, no AAAA record). Nothing was tested

### Requirements
- Bash, `openssl`, `timeout` (or `gtimeout` on macOS), and `dig` or `getent`
- **OpenSSL 3.5 or later** for the PQC test. With older versions the PQC result is unreliable (the script warns you)

### Usage
```bash
cp sites.example.txt sites.txt   # edit: one "<ip> <site_name>" or "<site_name>" per line
./pqc_check.sh sites.txt results.csv
# optional: TIMEOUT=15 PORT=443 OPENSSL=/opt/openssl35/bin/openssl ./pqc_check.sh sites.txt
# IPv4 and IPv6, one CSV row per family:
IP_FAMILY=both ./pqc_check.sh sites.txt results.csv
```

### Slow sites and time limits
Every probe (DNS, TCP and each `openssl s_client`) has a hard limit: SIGTERM when it runs out, SIGKILL 2 seconds later, so no site can block the run.
- `TIMEOUT` (10): seconds per TLS or TCP probe
- `DNS_TIMEOUT` (5): seconds per DNS lookup (`dig` or `getent`)
- `SITE_TIMEOUT` (120): maximum time spent on one address. When it runs out the remaining checks are skipped
- `MAX_PROBE_TIMEOUTS` (2): probes that may time out on one address before the remaining checks are skipped

If the first handshake times out the site is `TIMEOUT` straight away (one probe instead of about 16). A check that did not finish and found nothing is `skipped` in its column; anything found before the cut-off is still recorded. The PQC probes run first, as they are the main goal. Each site prints `[n/total]` when it starts and the time spent when it ends.

### IPv6
- In `sites.txt`, the IP can be IPv4 or IPv6, with or without square brackets: `2001:db8::10 www.example.com` or `[2001:db8::10] www.example.com`
- For lines with only `<site_name>`, the `IP_FAMILY` variable chooses which DNS addresses to test:
  - `auto` (default): IPv4 if the site has an A record, otherwise IPv6. This is the previous behaviour, except that IPv6-only sites are now tested too
  - `4`: IPv4 only (A record)
  - `6`: IPv6 only (AAAA record)
  - `both`: tests IPv4 and IPv6 and writes one row for each. Useful because IPv6 is often served by a different load balancer or CDN, with a different TLS configuration
- With `4`, `6` or `both`, a family with no address produces a `NO_ADDRESS` row (with an empty `ip`), so the inventory shows who has no IPv6
- IPv4-mapped addresses (`::ffff:a.b.c.d`) that `getent` returns for IPv4-only sites are ignored, so IPv4 is never counted as IPv6
- The machine running the script needs IPv6 connectivity to test IPv6. Without it, those rows are `UNREACHABLE`

### Tests
```bash
tests/test_ipv6.sh
tests/test_timeouts.sh   # needs python3
```
`test_ipv6.sh` tests IPv4/IPv6 resolution with stubbed DNS (no network needed) and runs the script against local `openssl s_server` instances on `127.0.0.1` and, if the machine has IPv6, on `::1`.
`test_timeouts.sh` simulates servers that accept TCP and never answer, servers that slow down mid-scan, an `openssl` that ignores SIGTERM and a DNS server that never answers, and checks the script always finishes within its limits.

### CSV columns
`ip, site, port, checked_at_utc, pqc_status, pqc_groups_accepted, pqc_groups_untestable, classical_group_negotiated, tls_versions_accepted, tls_versions_untestable, tls12_legacy_accepted, tls12_legacy_untestable, cert_pubkey, cert_sigalg, cert_issuer, cert_not_after, ip_family`

`ip_family` is `4`, `6` or `unknown` (when OpenSSL resolved the name itself). It is last so the earlier columns keep their positions.

### Important notes
- The `*_untestable` columns list groups, versions or ciphers the local OpenSSL cannot offer (for example 3DES, TLS 1.0/1.1, or PQC groups on versions before 3.5). In those cases the result does **not** mean the server rejects them. To test them, use a suitable OpenSSL.
- `FAIL` can mean the server lacks support, but also network filtering or instability. Verify manually before concluding.
- Checks run sequentially (about 16 connections per domain, twice that with `IP_FAMILY=both`). At worst one address takes `SITE_TIMEOUT` plus one `TIMEOUT`.
- `.gitattributes` forces LF line endings on `*.sh`, even on a Windows checkout. If your checkout already has CRLF, delete the affected `.sh` files and run `git checkout -- .` after `git pull` (or clone again).
- The script checks the key exchange and inventories the certificate. It does not check post-quantum authentication (signatures such as ML-DSA), HTTP/3 (QUIC) or protocols other than TLS over TCP.
- `sites.txt` and `*.csv` are in `.gitignore` so you don't publish real targets or results.
