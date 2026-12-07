<!--
====================================================================
⚠️ AUTO-GENERATED MIRROR — DO NOT PR HERE

This file is automatically synced from the private arpass repo on every
release. Direct edits to this file will be overwritten.

Source: technoblest/arpass / BUILD-HASHES.md
Mirror generator: scripts/generate-arpass-spec-mirror.mjs
====================================================================
-->

# Build hashes

SHA-256 of every file under `web/` (the directory served by Cloudflare Pages).

**Why this exists**: see [SECURITY.md → Build verification](./SECURITY.md#build-verification).

## How to verify

✅ **Verifiable via curl** — JS / JSON / config / image files:

```bash
# Compute SHA-256 of the live file at arpass.io
curl -s https://arpass.io/lib/vault-crypto.js | sha256sum
# Compare with the entry below for the same path
```

Mismatch on these = the live deployment diverges from this commit. Open a security advisory.

## ⚠️ HTML files: hash mismatch is expected (not a tampering signal)

**HTML files** (`*.html`) **will not match** the live curl hash because Cloudflare automatically injects the following into HTML responses only:

- **Cloudflare Web Analytics beacon** (`<script defer src="https://static.cloudflareinsights.com/..."></script>`)
- **Bot Fight Mode** challenge tokens (rotating per-request)

**This is by design and does not affect security**: the cryptographic operations (key derivation, AES-GCM encrypt/decrypt, ECDSA signing, Recovery decoding) all run in JavaScript files (`lib/*.js`). HTML is purely UI structure (forms, buttons, layout) and cannot exfiltrate secrets without JS — and the JS is verifiable.

Additionally, `Content-Security-Policy: form-action 'self'` (defined in `web/_headers`) prevents an attacker from redirecting form submissions to an external domain, even if HTML were tampered.

**Practical guidance**: Run hash verification on **JS files** (`lib/*.js`), the **i18n JSON files** (`i18n/*.json`), and the **published hash list itself** (`/.well-known/build-hashes.txt`). These are the files that matter for the security boundary.

## Signature

The list is signed with a release key that lives on the release machine, outside GitHub and Cloudflare. The signature is served at `/.well-known/build-hashes.sig` and covers every non-comment line of `build-hashes.txt`, sorted by byte order (the header with its timestamp is not signed). The public key is the line below (the same line is in `web/.well-known/build-hashes-signers` in the source repository); save it once and keep it rather than fetching it from the site you are checking.

```bash
printf '%s\n' 'build-hashes@arpass.io namespaces="arpass-build-hashes@arpass.io,arpass-build-hashes@staging.arpass.io" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFidEdCPmOoJV9Wqf9mWDu47YVxFx9lpxybII3rfosDp arpass-release-mac-2026-11-16' > build-hashes-signers
```

```bash
curl -s https://arpass.io/.well-known/build-hashes.txt | awk '!/^#/ && NF' | LC_ALL=C sort > body.txt
curl -s https://arpass.io/.well-known/build-hashes.sig > body.sig
ssh-keygen -Y verify -f build-hashes-signers -I build-hashes@arpass.io -n arpass-build-hashes@arpass.io -s body.sig < body.txt
```

A list without a valid signature means the deployment did not come from the release machine (or was not signed yet; signing follows a release within minutes).

---

**Generated**: 2026-12-06T23:13:56.928Z
**Files**: 267

| SHA-256 | Bytes | Path |
|---|---|---|
| `a199c2c1c0635a19442cf0d7428a61e07bdd4ecb48adae4b11086d1500bb10e8` | 14372 | `_headers` |
| `322bb043cefecf44444d22ece3c08932f9b7af3f5e5a72321867df46770262c9` | 124 | `.well-known/apple-app-site-association` |
| `3f8beb570b36974b4562f475aa49a29b5b3525faaa65961358d16fd790eb7a9c` | 881 | `.well-known/assetlinks.json` |
| `7ef3aeb3a59bb414267bc2983d1586bfce8ca7a94d4c61ccfde8e578e7eb14d3` | 215 | `.well-known/build-hashes-signers` |
| `978fa78812d00a1b16159a21658da01a4a701454a4028089b2fd2ca3a7254582` | 505 | `.well-known/security.txt` |
| `1cba2ca0f25f18810bdd57c43da59653cca2adf82805fef92d2276c247d5b846` | 238081 | `app.html` |
| `414bacdb4b69cf837f3696b142ccffd64bb58441ac31f4596c72c7fd6b87ed70` | 6643 | `ar/download.html` |
| `94781a04f4960050314d710803927e36a57884d77372902c46bcd91a1784a3c4` | 93031 | `ar/help.html` |
| `03ad205f651ba1dc56ef2d87e9f0f35d4d2b5784b373fd00a637144ea3c40e8c` | 100017 | `ar/index.html` |
| `8165dae223c8c3ee58f917f6bc2c572467e395f072a9bc0b8fffef0b96580178` | 15184 | `arpass-emergency-restore.html` |
| `1e852fb57a76a006193b3009c92f6b48d242ef50698f0ec217d336436c12e32e` | 66067 | `arpass-image.png` |
| `578c43b2fcee11a4ea1ddc8f3ff0b3c19cb77d819f8eb49a271a5ab42d0bf80e` | 58254 | `arpass-image.webp` |
| `f47c46f51fe6630f11e1287763f31092ced8c5642a53c822dcfc98535120817d` | 6322 | `de/download.html` |
| `48fb16192e3e78c2d0d26898a97cc68d2e0a327606d9ab3810acddab519a36a4` | 79220 | `de/help.html` |
| `a34db08b7b95e918d2bb33c13dc5167abe06d62eec678bcda04527b3d440b025` | 93062 | `de/index.html` |
| `7329551e8f2573fc41960ae4992fa96949fbbf2f01a854cf45155e549f935289` | 1585 | `demo/demo.js` |
| `4d52541fc8c6bfefff05a7de6192c77cce4cad6a828728dd94301d8d9ecb554c` | 1612 | `demo/index.html` |
| `96771777e77cd463747bf5c18103bdd18c809e5c631f5b32f1e8fa885ac2f2f3` | 4620 | `demo/login-en.html` |
| `b2d8cf92b9f6a125c6eca8d22e104f37497dde0d6f499dcc57601467e523473d` | 4913 | `demo/login-ja.html` |
| `834a15c9174f05580ccfbda2469d7b10a3f38b2f404f0850d7353decd44f21ef` | 4585 | `demo/nav-en.html` |
| `7d3292a72c04fb53aedc19ba77d17f41d75d17ad528914672eff29e38af0e590` | 4877 | `demo/nav-ja.html` |
| `3efbd049a8e42e34c60999ea4b6fc5a2c04f871c3a43e358f40cabb11d910280` | 6250 | `download.html` |
| `98f6058bf008cd61d03b00af3fd348932f3ad0bc87d1fc882da7ca788a22cdd9` | 1320982 | `download/arpass-for-safari-mac.dmg` |
| `e3fedc2ab36d297dfa3a7d58a997e4e962f8b607ffdc0e4772ffe4d1403ac43c` | 260 | `download/README.txt` |
| `0c39aecd2bdad3da24bdbf177c68cc9d8b4dffe16e84f35bf4708d8947f8b48a` | 6015 | `en/download.html` |
| `da6c30aaab930b103e8fcc77de5fea0abe218e42ed91020974de12742baebbeb` | 68997 | `en/help.html` |
| `835a620532896b6e80cf0dff789aab99434618f4df097e24206983d5218888ad` | 90004 | `en/index.html` |
| `29b6f1bf523308b9a80a1f8b6d3a1c457293f28c0ff8333e0dfe3802abc146ad` | 6171 | `es/download.html` |
| `b5472832eba11892dfce3b1f46baeaf745d69861da126e71c093a550204b398b` | 75686 | `es/help.html` |
| `4edb8aad9a90be2b733ce7e0004964c6c772bbf6e166cc41982d0bc018291733` | 91933 | `es/index.html` |
| `057c6a0e9e91c0dea36007e5d77c58ed6d455f9043be2ad8fe757732a03a2fcb` | 919 | `favicon-16.png` |
| `7b5aa519e358f2e3c50c6f1c6851728384deccea32beaa7e41588d62dbdd05ea` | 2622 | `favicon-32.png` |
| `6ec7268d5c880a16e058ba6b5a7c1d13a57f92a617ff3886a47d76bed2c88714` | 8673 | `favicon.ico` |
| `8a4e6badc50ad4e203e14b396827a8723a9740412ffeb3e9d9bdd037fcbd35af` | 6365 | `fr/download.html` |
| `ec9f4ee4683a3b51d2f4f2786010c2eb8625fd378854d56d1386d13521b1eff2` | 79069 | `fr/help.html` |
| `a31d70f9c2b42f879bb29c525d2d6e3ef94ae1ade646d1a2ea02c0b0af4307fb` | 94044 | `fr/index.html` |
| `ece6e7b94f51a3af8fa02ffa96bd354c6dbbb3f1c8be18d78312371f56fffc47` | 5052 | `guide/ar/index.html` |
| `8197399cab569a587740ab34ca2adc294f7f1c4b99059d1b2114a69248b82d80` | 14339 | `guide/ar/security-glossary.html` |
| `c254b603c315d20cec205b3f161f702339d6146ea897c4e6559d6f500352f06a` | 11469 | `guide/ar/yubikey-arpass.html` |
| `f23acfda2cfd1e01df9f9212db6a58846f5fd9e5e92aa6094dc3fc09d5bede8d` | 12861 | `guide/ar/yubikey-guide.html` |
| `d77d0a5ac3b2a6334288ce59a4d2ac995edb284be69ff4458923de91d1e2caa6` | 10000 | `guide/ar/yubikey-price.html` |
| `e02b029fc3f2d91205fcc0c55c95ce0853464162d27dd75734bd9cb1f046a273` | 11803 | `guide/ar/yubikey-vs-passkey.html` |
| `ef5263ef1054dd5d1be9e130512f59564e42560022d6caba009b1415fe177892` | 4613 | `guide/de/index.html` |
| `51d1a5712712547dae90152a06b751da206a73ec81316ff216bfb451cede82ab` | 12269 | `guide/de/security-glossary.html` |
| `de54af06f8f4fcc764c2c13a1f6496c024a12f71c49e87245bab535958986e70` | 10230 | `guide/de/yubikey-arpass.html` |
| `aa6cecbdf828aab9da67e8f88a0f73fc8328abb5568868925a8b87d390a3e786` | 11082 | `guide/de/yubikey-guide.html` |
| `7ae20827996bf4f4572464ab8788c25d1b94017b9155defce43014707b57720b` | 8801 | `guide/de/yubikey-price.html` |
| `ac78d6da892839469bd48d96d9fe42dc56bb98bd199e25050f40e3dbf6343e5a` | 10211 | `guide/de/yubikey-vs-passkey.html` |
| `c54412c8b17abd8f7f1c9b46a76127dc28e2a5ed68012376ab2123ca2f4e579c` | 4443 | `guide/en/index.html` |
| `4410dc493cbbde684c9cafad94f56d9e5b411d28eb84b9b3bf3ec9663b3cb6ec` | 10701 | `guide/en/security-glossary.html` |
| `5fce45849aded4f139333de372f094fc7d3abb52555e820ab432887c237e9098` | 9241 | `guide/en/yubikey-arpass.html` |
| `25b06352a30d766c6d5d0d9b9a2a131c123c49a1dae2f9819c9aa86a19c42290` | 10551 | `guide/en/yubikey-guide.html` |
| `01b92d006ddbc1d90184db7aa90f62c57fb49c9fab220227ced7e8587cbc8b32` | 8248 | `guide/en/yubikey-price.html` |
| `ae32625ef2d23d616cc7bd18f5be18184b8c2c856149e7dec3af075af4c89733` | 9520 | `guide/en/yubikey-vs-passkey.html` |
| `9f04c1fb44aa7d49500be7301cfaac42619565615657087431af8878c2e05c8d` | 4698 | `guide/es/index.html` |
| `f260fc14130dc47216144a4b5bb4a3f28fb770e8d701cdb758f728c8b4758c1f` | 12249 | `guide/es/security-glossary.html` |
| `f9210310b8273f1bd80415374ffea1265b25bb0174f0674e0dadb57a6ef7a829` | 9703 | `guide/es/yubikey-arpass.html` |
| `f846df75b0110f3e0a5b71b98fd1cd4649221717604a7d3930bb220917f2dec1` | 11243 | `guide/es/yubikey-guide.html` |
| `1552cdfc1a5a93a59305836921760ea11582ae2b408aa47f7227daa83bd227cd` | 8750 | `guide/es/yubikey-price.html` |
| `75c0cf0452cab6493dbde06faefcc9e6a20faeb8b79c108297db28799a9cc6f6` | 10198 | `guide/es/yubikey-vs-passkey.html` |
| `0630266ec521fa243db2fdb7dd3df2754ddf618237a08786749386ccfa3e3075` | 4718 | `guide/fr/index.html` |
| `be49d2409396f3b5b375028b14d40d3842d474db725b2a2d5fc4be5ec1eccc3c` | 12621 | `guide/fr/security-glossary.html` |
| `a3b04c20b5cb525e48d34b8f250cebaac710c192a5e8a2d83cea0b38d5a37fdb` | 10242 | `guide/fr/yubikey-arpass.html` |
| `af1cb44ae5f7adfd0c69ee9da7fedd6f0ee3d8ce472dbf01252e8658a7d602e0` | 11506 | `guide/fr/yubikey-guide.html` |
| `c6d7bfa5599748ce02ff56b116dbdab594f07af8b6f144108395070326acaa59` | 9081 | `guide/fr/yubikey-price.html` |
| `94ebbff13185b63dc6d849386661a32929a44f2b169cec7dff4b936146616d48` | 10491 | `guide/fr/yubikey-vs-passkey.html` |
| `62941e05a30a0052dd347d0e700e93488e4d29ae4830d61840d42c99bf243c0b` | 6515 | `guide/guide.css` |
| `a5fa5724be8c0421be1c1b127fe541b3e58235e9e449221968a40d0ee5b9c5a8` | 5945 | `guide/hi/index.html` |
| `20a054e7aa01e85bf94a0baaadb7532d52fc73392c74d9596622813a1f23390a` | 21413 | `guide/hi/security-glossary.html` |
| `4ee428f3782dc86df886a3953e1752c5bfc9c709a43e33e8aaf07177fbb0d77c` | 15705 | `guide/hi/yubikey-arpass.html` |
| `ef1c9535b1bd960a4fb53c2000472a7acaa7c908fbd91403cde828647cc2af72` | 16154 | `guide/hi/yubikey-guide.html` |
| `7ee906e8057b9ce4ea749350bc6d51edd3bc40b5b1a1a47a050fe47250438086` | 12130 | `guide/hi/yubikey-price.html` |
| `a6761d087c9f824e592745821269a7e09eaaf668f2a7fa9424bfb8bc94652a95` | 15432 | `guide/hi/yubikey-vs-passkey.html` |
| `b169ce49108940749534ab9213fd58f619c9b05d72232f1a346efb46ab8dcdae` | 4547 | `guide/id/index.html` |
| `4265410514db2b586a78997e4f8b963843d92fad8dc308b52ef88748ca677d8d` | 11573 | `guide/id/security-glossary.html` |
| `ab37f517912a65d4ce1ff79593eccc2108480988ca6803174e3cead188978683` | 9432 | `guide/id/yubikey-arpass.html` |
| `4a08e88d14d53f31b0a9fc801611309a823b6adf3f36954b39daace33e702505` | 10647 | `guide/id/yubikey-guide.html` |
| `13e886587a3782cb8a7e269c25a92547e5354287db45f049edde538be1ce8ef6` | 8326 | `guide/id/yubikey-price.html` |
| `90b3550bc7eccbe143a57ecd58999624ff8be9b8a58ff0049229bc369a0dbbd7` | 9659 | `guide/id/yubikey-vs-passkey.html` |
| `5d173002fa3a39230e7a9af3435ad2e6e8b34b9d90b0d0097b514794d538b98f` | 5645 | `guide/index.html` |
| `842769097e65402801f739b80ef81aa33d1f4cdf77f298aa4ccb03523a05a76c` | 4565 | `guide/it/index.html` |
| `e392c6c4459946054fc7461f9c43f92a49ebe25d58a46815073da554777d0e73` | 11749 | `guide/it/security-glossary.html` |
| `b5ebbd330f8c21783aa24ed11e38ed7d9cc81a87c70449bb821380c28db22e83` | 9646 | `guide/it/yubikey-arpass.html` |
| `f14fb5dbc94885f390ffa37250407076ab41923a8538fd8f7f13b6a23d76a96c` | 10958 | `guide/it/yubikey-guide.html` |
| `f1373a16cdb8ea649f0cc09fcd85d69f117986c4350f02ac3162b5167345767b` | 8609 | `guide/it/yubikey-price.html` |
| `12bfe47830300a92acc39287cb90c0eb5a83d842a8a52ef006144d3ed723b0a9` | 10045 | `guide/it/yubikey-vs-passkey.html` |
| `cad998679fa5180d1f063c8959ec9035c4e4f9d9f96fd16594a88767dde36fbe` | 4571 | `guide/ko/index.html` |
| `1129b8efd3627ef1385f0d447bef13b5149baca7265ccec1601199564beae2cd` | 11695 | `guide/ko/security-glossary.html` |
| `e831c2ecd898f3779c5c0ae7f40b574f62450d7751ecab848d8cbff6d3c4bc70` | 9896 | `guide/ko/yubikey-arpass.html` |
| `fa417f4a68523554419f3834bd21839c04d6d150274a2f49cfd90460eb1a4b1a` | 11237 | `guide/ko/yubikey-guide.html` |
| `57b732369f1aaa8b8cf9b5d8969b2a784fd2ebe95557bd18689bbaf798bf2014` | 8745 | `guide/ko/yubikey-price.html` |
| `2081c44eea53456bc73423c0e914d2cb9bb60750f3cf55502537b234694c26d7` | 10144 | `guide/ko/yubikey-vs-passkey.html` |
| `8d89889cdbd36786324499a0df921aa74752ec3e6c49f470ce7aff6746536ff7` | 4649 | `guide/pt-BR/index.html` |
| `f1f974fd5f828f509fc9a3d474f0052894aa18e515e02358b1b84f7f622dfb79` | 11969 | `guide/pt-BR/security-glossary.html` |
| `2417b962e78bff28cec4285af7c75aa11c4751b1896b6789e27ff3c8ee2df68c` | 9702 | `guide/pt-BR/yubikey-arpass.html` |
| `2e098bf1a4fd7b2dae2a39f1449de3b089dc22e32b66aec0a00741dc9def1bd0` | 11115 | `guide/pt-BR/yubikey-guide.html` |
| `2c47b19ec4b79b69080f4eec91b171f232a305b015600e6cbcdf159663a43049` | 8723 | `guide/pt-BR/yubikey-price.html` |
| `d6da177944adecc28bd44a36c3b2daeba0ef1f619041adc045a5515603a1c51d` | 10049 | `guide/pt-BR/yubikey-vs-passkey.html` |
| `4fec79ee4551317ff99caca7d51ec859c360f31dc31f0c585240687f65145944` | 5420 | `guide/ru/index.html` |
| `99444c48ae9b0a9777c12854ab4d0a683fdb30b66587149ac04a7a9d9a2caa2b` | 16781 | `guide/ru/security-glossary.html` |
| `433869cb0d10cfbf535aef4289494536d5988b2b45747f83920976fe39d36359` | 13184 | `guide/ru/yubikey-arpass.html` |
| `edf204f55b064dbd170d7378d83b066b02cc8c0903e7d768efdeabf4efec5a70` | 13984 | `guide/ru/yubikey-guide.html` |
| `63d035ab1886c491c9526c967f4d944d26c2636aaee65748abab040d1d50ae2c` | 10463 | `guide/ru/yubikey-price.html` |
| `b45daaa68bebce66395a17dd9dcf3f1e4cc9c409852a38d78a20df0b036b8749` | 12937 | `guide/ru/yubikey-vs-passkey.html` |
| `d351b666cd974c2ea1e1f40f64f6fd028f2de485e600c4f6f680caf3c084db17` | 13377 | `guide/security-glossary.html` |
| `a63e9216051dde00faad5c8152103e826db7b009d11657e07f50b5263f935f6f` | 4625 | `guide/tr/index.html` |
| `538a3b663dbebb9a006f678710c49d5b673861bfa723c51261e4ad1ffb2092f8` | 12098 | `guide/tr/security-glossary.html` |
| `02cb52825304ea5af34f82c61c2b919ea4e88dc09c6582ef838a9d286911c22d` | 9623 | `guide/tr/yubikey-arpass.html` |
| `8e11117d03048a38797e4e94705d2f923f80883a525915fb28d9ca6d3f7297d1` | 10860 | `guide/tr/yubikey-guide.html` |
| `eac471dbcf27f002f7e497dde55719676fcb3ed3fa1b44402b951e6c5001435f` | 8420 | `guide/tr/yubikey-price.html` |
| `0d3172672c8b777c55d0f02143d245643918f53a74758ff4435e71faf06da0d1` | 9814 | `guide/tr/yubikey-vs-passkey.html` |
| `39c685ffac5289b03c9029805ad1cf791d3fae8e0eea5414d60f6a56e9484a51` | 4908 | `guide/vi/index.html` |
| `88e93071a8f8c2d9721239c791f9e9f8209655f9c0d1f4b7ca24bbae18ee6a09` | 12835 | `guide/vi/security-glossary.html` |
| `f3d7f4c53e4086b2a4a398fc63195869b4de6edb162497928bb43680d3ea6d1d` | 10476 | `guide/vi/yubikey-arpass.html` |
| `083fc6bc4221d4df39efbadd0d3cb13410e6161eec1c62559dbd2b1bdb779b3d` | 11652 | `guide/vi/yubikey-guide.html` |
| `c940ea057e2b8c1821d4938d3e43807e8b77f8b9bbe89f6b199700dff1a0bf55` | 8961 | `guide/vi/yubikey-price.html` |
| `a250cc1eda149cc8b1b129c96f229eaa7d4c69c99a35d2e690baacda5af66df1` | 10714 | `guide/vi/yubikey-vs-passkey.html` |
| `249cde865b2628a83abe4a3c1f131d141a94199ce77648b8a2e2c1be3d53d42d` | 11027 | `guide/yubikey-arpass.html` |
| `cf0f03febc29f478fee959acd8629ec23b198bb6b93d1392c928a390e43dc6b2` | 13217 | `guide/yubikey-guide.html` |
| `2b72adbe1c4bb03bd6a71d16586c090d8f8c78bc18c9dabe79bd09ef73a0913d` | 10529 | `guide/yubikey-price.html` |
| `4a7c9347dd39552014437f63f8e63565001fd15e3420104e492daad6f358b606` | 11536 | `guide/yubikey-vs-passkey.html` |
| `e2d98a836ab84272bf3155732b34d7b8bf34b9bb77cb521f0bfe7215ce8409aa` | 4488 | `guide/zh-CN/index.html` |
| `2b1901b10b47e3777836b87a519935e0fe9a99ed6798452f5f25f652e225acd7` | 10434 | `guide/zh-CN/security-glossary.html` |
| `2a20f0957c1f2a69dab982f22f2534e64fef2eed5b1abb9fc35c7f8a89604ce0` | 8911 | `guide/zh-CN/yubikey-arpass.html` |
| `9345495c581ea2e48ed5701e7167f861c410f08c97978b27fe3fa18dffd04d9b` | 10516 | `guide/zh-CN/yubikey-guide.html` |
| `3564de74da49c6473c2721e2eafb98b35268c21c7b3982edf344266206a2bd1b` | 8169 | `guide/zh-CN/yubikey-price.html` |
| `167f96eb210f37419c2298b3d4a8408b859c204799f16f2e4fb04056129d1b0c` | 9110 | `guide/zh-CN/yubikey-vs-passkey.html` |
| `4ef8702991a2d0aff1378e19d59125861fb20fa4039818a423543a1c506225dc` | 4470 | `guide/zh-TW/index.html` |
| `fbdd499594ce5153e15dcd483d04e6ef596ad631210c120418061a753a8dbd32` | 10589 | `guide/zh-TW/security-glossary.html` |
| `bf6a447a4de5707c6444fd2dd7705a5e9b24d414f199352859f3b26e83aad577` | 8912 | `guide/zh-TW/yubikey-arpass.html` |
| `add80e16de903d40f28ff3ec1f1f029f2898b33bd18f72129825014ad445be30` | 10470 | `guide/zh-TW/yubikey-guide.html` |
| `eb06e0eb1abd147ae3b026e33a5e2332bea3a0f12f55f2d6fbc858f66e25656f` | 8182 | `guide/zh-TW/yubikey-price.html` |
| `d582ed7036cba3bac4b329bded0813ff2e06dfbcc44106f1e0b81e24d6c3a505` | 9136 | `guide/zh-TW/yubikey-vs-passkey.html` |
| `88c3ce14ea16b17902be6c528ac3faebdb025fdf00591876c98008d1ed9a5df6` | 81203 | `help.html` |
| `473e43994df05b1fd0517cc91e30e38d4017c16cb7da81ff0c029fc9f4a763bf` | 7479 | `hi/download.html` |
| `c0af74fd643b6d98d52b441cdacac6d5a47482604d96c61194b01131bc4049d0` | 123456 | `hi/help.html` |
| `15f9e4131aa062fbe9d12f4de8a408e1aec21033ffcbee22b05ed3c19821b45c` | 120555 | `hi/index.html` |
| `64cb9e1ccb90bc2d0f3eac3236536b184bb98eb6301921232d0765f53aa9c2e1` | 391169 | `i18n/ar.json` |
| `14c7918d3b0bf485f7a3e852570d39fce0058cb1bf2a8e09a7ec2ed7240e332f` | 330004 | `i18n/de.json` |
| `75d3ea570e0f3303b90ae6f884b6578eb5cf78e05a57fc39ab6d119668dcdda3` | 291240 | `i18n/en.json` |
| `dd0aeed52b1012b82e8e4a9a2e2065d3beeb1e0726764ff9f6215d43f12dec59` | 316636 | `i18n/es.json` |
| `8144520cc8249c62f4664afec5a288e1b2762767c3bc087a69eef281b8bbb0fc` | 331145 | `i18n/fr.json` |
| `bd8c16bf4dffc9eb52f71f10b4dd947dcde6fc1f8c1b2ee9d5155f16982f07e0` | 537424 | `i18n/hi.json` |
| `69a392c46898b31030b1b438568c9fc331056726d955b7ef09a0289934aba637` | 303642 | `i18n/id.json` |
| `9d952f596ce228e32f88ef1c61da6a9f607fef4dbab929a86e771ec71e8ea39d` | 315268 | `i18n/it.json` |
| `051541ac476e9b96909e17a51df72b0abcaef1a6af739b41cc76b1f03e2e1e9e` | 351282 | `i18n/ja.json` |
| `98e8c73bd2fa36d35a0e71356d17e09fdd2368013861a2ceac6f87f8207d4c11` | 327746 | `i18n/ko.json` |
| `86d4dfa85d20da569cd53a8ef449ca85acb3c8530c2ac8ce4673fa9436c82821` | 311016 | `i18n/pt-BR.json` |
| `1ac7e524599d01e0150eb208a6ec9aff1c88f78c12df1119fab8e63dfa779579` | 5733 | `i18n/README.md` |
| `ae957113aeb409219c7a999b1f165a5b88b2243d5ed45b057bc72d13b0f58c77` | 450822 | `i18n/ru.json` |
| `d301c0dc3de1e7a07aac0ae581fc0147aff1ef010c2591a449a24c8e87ce2244` | 310848 | `i18n/tr.json` |
| `2c55ec06ee7e50d1d7627f15a48df5317bbcf5fc6e05dce29a036765588b9ef6` | 338406 | `i18n/vi.json` |
| `8a8b7b83fd4fd8230d4a1c0ae9d598bf28106b526763692643c0ff009948833b` | 277730 | `i18n/zh-CN.json` |
| `65efd48fab04b64d51540bc52266d25e3ef4210cddc0d11146cc44457f868a32` | 278289 | `i18n/zh-TW.json` |
| `3b6ebd274fb5e626bcdcffd2a2b3b54553762ab3db649ea4763d03871103c1f9` | 802507 | `icon-1024.png` |
| `811d131aef14dd518b76f29ec17e251ab3be7fa83b22eb22d03e6367698cd218` | 43138 | `icon-192.png` |
| `d831b6b3f1de1b59cbd69850f49d3a510969587bbfb6bebe6a4a820b8754fdd6` | 237413 | `icon-512.png` |
| `384d98b1e2e8de3ada02d5266ae3e39f9c47016e8b7a59f3846a88dde1fab8ee` | 39310 | `icon-maskable-192.png` |
| `8a7e1228b8f1290433f447dc20864ba3fdea26dd1236d38d96213e632bcc9fad` | 220761 | `icon-maskable-512.png` |
| `a31dc49b53cd022f7b81f5507d0884ebd63b45cb29b9abb482bc31f929b2eaf4` | 6081 | `id/download.html` |
| `c5d9950534ed989e76458d77484d80acabacf7abd3212c50af7d0d0b2b0d7501` | 72746 | `id/help.html` |
| `fa110c02af6fe2f690990d8cff7fc99cc98839a4ec6ce41c695406adffa6c84c` | 90674 | `id/index.html` |
| `68f44fad63251aaa989e95c7fca3257ecbe6a1b82bfd69d4e83a158e0e922981` | 65334 | `img/arpass-mark.png` |
| `cb2fcd992f534f15f835528b34b839706369e7c0ce855af1d21c9077ac22ecea` | 13617 | `img/lock-icon-gold.png` |
| `53a1bb7f91edd2e08f50eb2c7e0a55c6ed95760a80595e0b8e46e81714ec1e47` | 98166 | `index.html` |
| `3577082dc5179414ed3764d621f323026544c761f2b7fe79e441bb33b3cdce5d` | 6163 | `it/download.html` |
| `40160f87206abeb0730b5645b9fe5aa4c6f13e4c7aa6c0470516ae3326d09363` | 74907 | `it/help.html` |
| `51a7de5a9bbe73c67d6e7b2ffb6867e0dcd9388a61771e158435741bea24ca23` | 91576 | `it/index.html` |
| `34b5bf9788ee78e0c583a3f928f28a4c0acbf240a7166bc678f25a828ceb60ef` | 6323 | `ko/download.html` |
| `a00fa95af5314e0df545074d3f7538489b3dff9721c147ecca73e19d19487399` | 77228 | `ko/help.html` |
| `2c5e321f7edf9e5c6d58b5f5b6ad06e6a1f909c6790c3b2fb6ea2a3b199700ad` | 92971 | `ko/index.html` |
| `2493873ddaf0bc27cea901257d0448375f0da963843075e2daa3324e49e4fd5d` | 14880 | `lib/android-autofill-setup.js` |
| `0becc315cf1a112c96d83558b431e0f7664c13823c0ff8bd58a788f649bcc307` | 724356 | `lib/app-main.js` |
| `957c4e77fc8aca948f8c57cb2b940f42b1ab4a6cbace2cd4804c54bbf0c13b3b` | 54684 | `lib/client-auth.js` |
| `b99b7097f89f1978fdb158b005654286e66ba0734aad6f80fe0db9efa676843b` | 18046 | `lib/csv-import.js` |
| `6bbd8b3f428bfbb91e899cf1bda8a4d5e199df353ec5133cddd8ec303ff19b04` | 79043 | `lib/dicewords-ui.js` |
| `2b44ba4654b9516804890899dbc0c996826715d9cd3980fb01470614c7c12a34` | 23833 | `lib/dicewords.js` |
| `54b0d6fdeb01bb8bfb35285f8809fddae1b441bb8f269b97614d2dc45f0d6b67` | 626 | `lib/download-main.js` |
| `d44eb2a8b45e132405ef9ed38fa8f697ab3b30a72bd90ce3b27049a54e558343` | 12100 | `lib/emergency-recover-purejs.js` |
| `87a1d6a307a6630d0a0ac68c2ea9ee83eaf7d11c46b7a4ae2b348f0cc9cbbd1d` | 47013 | `lib/emergency-restore-main.js` |
| `1a1f069ce210e29a8d7e3288ec70a1716c0d138ff0f61a2278f6b38b49b4c648` | 2657 | `lib/help-main.js` |
| `e28daf5a58671268fc966355ba5c082dfafb1c932db361996bdaefd05d000e49` | 17941 | `lib/i18n.js` |
| `ea255434dfdb2c5365493abe25715164300b0883c64b81601ef292588ce2a2f6` | 5748 | `lib/idb-cache.js` |
| `2d299d83fcf0c8ba16df3a797d02a5fba286fd7066ea10a844f345b41ccb8312` | 5754 | `lib/image-compress.js` |
| `7868bd1ce3dcca12c717ebad34ac47d10c9a52793f2a46ba1d4fcfd6fd49ad71` | 2189 | `lib/index-main.js` |
| `f4ad336ce0b8d385dc02ebce583d4bac2fbe9e32b4903066d81f5f91727db764` | 10097 | `lib/local-cache.js` |
| `c632a26949e09216ea5d9f21aafac78f0ec6c551a2e8bde216f72251bb62352f` | 9940 | `lib/lp-pricing.js` |
| `08f6235eee2b83d01cc9e419fb644d8ce7710ded5d21d210e802c7c3f3e4898b` | 12565 | `lib/ocr-vision.js` |
| `519d40b5a7595b8dc6177f0fae3233b184933bf4fd019b8372d20dfe2e409574` | 7674 | `lib/passkey-followup-ui.js` |
| `41371abe4025dad08de363fc5df9cd350e535ea815f1b62636a0d6558b287301` | 16572 | `lib/passkey-stores.js` |
| `2edd7410d86986f0658251500473e07cc5ba22cfe5bad6f40cc12c4fe38b24ee` | 659 | `lib/pay-cancel-main.js` |
| `d5b80baa47b7993fe395a6752933e2f6364657054c88f9483928357cfdaf7fc3` | 1087 | `lib/pay-success-main.js` |
| `890960c51e5a485fe4c1ba9f6b0b2dcbd93f8e162e64e9ce8575be2269f8ea71` | 3634 | `lib/pdf-to-image.js` |
| `79ccbddc603e7b52fd36a263d9a0d0d23a5cc4f1590045c27909c42caa06a519` | 5683 | `lib/pricing-main.js` |
| `3b8088da57b88bbe910d7b1493aeed137a16840b4050223728614407bb4d5fd5` | 17027 | `lib/profiles.js` |
| `bb93c40c4cf1a496da94c7dd7e39a474723e869e7767fe85df54b8fa446126b9` | 13494 | `lib/pwa-install.js` |
| `0a65c9a64b81cb945a445c5aa3e5e2a9e62383590a3059a2a151af5bdfd86cc7` | 14661 | `lib/qr.js` |
| `0d45771c4ab7291a467ff5af89571711044b3b0f46ba530d0a7265bb94fa6171` | 8196 | `lib/quick-unlock.js` |
| `d76060e54630df3ab8cc037e7ff2f76cec15e5dfbcc188447ea7b7cbce936e5e` | 21867 | `lib/records-chunk.js` |
| `52adceae7b6538f7c55d5e3f74199fe4baf8b27562a742f8894983197e65d7c8` | 243785 | `lib/rust-crypto/arpass_crypto_bg.wasm` |
| `0b284f90859585f5d431bb76cd1f477fadb9ce5e5223565055fda04bd0ac2ab9` | 112104 | `lib/rust-crypto/arpass_crypto.js` |
| `0700d8a98ce4cd75f7f51653ee0fc519b660d38d9e1d662bba64e6ae46aff04d` | 15267 | `lib/save-debounce.js` |
| `907f5ce3bf5908037010821d9973e66ce607b62ab86a2cad3f1a1ea2147bfb28` | 663 | `lib/security-main.js` |
| `3c789b7feb40a662640a5fe78e32e78f3acca61d3de339ed9ee374b7a3740fa4` | 14530 | `lib/totp.js` |
| `b70083db3a2c9cd0e1ddce439f5637dbfb5e7cd626a97e7382543397ad51bea9` | 8239 | `lib/unlock-have.js` |
| `3b3410427e0f531ede9a51a0fe4efb5d9bb60cccf493b68a2c5e417d5f61a55b` | 456131 | `lib/vault-client.js` |
| `0972c87ee82582f2e0760c0d34ce11c043baeda3e6658f306af735c184a6ec6f` | 177254 | `lib/vault-crypto.js` |
| `bc40c8a15196236b2314db0856f72ca0b49980cd5413b8c852a7349f5fee0859` | 256885 | `lib/vendor/jsqr.js` |
| `c6596eb7be8581c18be736c846fb9173b69eccf6ef94c5135893ec56bd92ba08` | 11358 | `lib/vendor/LICENSE-jsqr` |
| `c518e8e7d6fd6add47849fe528790af26533102d1ac898882dc1df49a76f6678` | 1915 | `lib/vendor/LICENSE-noble` |
| `640b215ddbf52e1b9f698d24f645e11db72ec64573d4dba0695af8be3783f3f5` | 107010 | `lib/vendor/noble-curves-and-hashes.mjs` |
| `0d542e0c8804e39aa7f37eb00da5a762149dc682d7829451287e11b938e94594` | 10174 | `lib/vendor/pdfjs/LICENSE` |
| `27fc2a057a00f92a4334ad06e17dbd7259912954e9fb7f76400bcca5fd190a9c` | 352645 | `lib/vendor/pdfjs/pdf.min.mjs` |
| `1baa1844c89c80a5b2797c916e75ab29254be46d8e9cb53cb6364d7aad84be36` | 1375838 | `lib/vendor/pdfjs/pdf.worker.min.mjs` |
| `18d12d607bda7ac5cc673ab515c2ed1a706483bfbcac7b20273f93368a6db62b` | 20 | `lib/vendor/pdfjs/VERSION.txt` |
| `ea91d7118a5395289170da848b7c6758b996163bfbccf312591ab65a4911b7c0` | 51907 | `lib/vendor/qrcode-generator.mjs` |
| `08c94a8c8c8778cc1c643a7bb7d3a8aab93f2ccbdf78a6ea2f85a721ff0eeb34` | 27572 | `lib/wordlist/ar.json` |
| `18832db4d9a83b08c11d760badb3b8a904a9ccc8684624012bcbab79abafb27c` | 22546 | `lib/wordlist/de.json` |
| `cfd641621d8112dc09406e9f21708f0bf84b791bdc86ccbeac198ba4cd7b3116` | 18340 | `lib/wordlist/en.json` |
| `7570ae0388f05cf79b4182fd85c804b2686d680b467d51e014440107aeab44f4` | 23732 | `lib/wordlist/es.json` |
| `ac1d9eadd4e0eb5bfcf3b6eab2adb5ab2b46dea0edf77f22b49b7b0d420c221e` | 22035 | `lib/wordlist/fr.json` |
| `2f83eb3f9c2e2cbc667be85e87aeb2adc980d84937fc24acd84ba5f8e0601497` | 36369 | `lib/wordlist/hi.json` |
| `5d37919369dc4c0cd94fdae4fdb81c9534d9584d7a41cc1b0329c44866687f8c` | 22226 | `lib/wordlist/id.json` |
| `b783bfea0797f3db489a199f4978399550242bd49bd0ebc82566c41334745f4e` | 22159 | `lib/wordlist/it.json` |
| `c4d7f4d898bd4f4a9e2c7cf9b2f1450ea0b71e3fbfcf9286ab83b6aef3604456` | 35652 | `lib/wordlist/ja.json` |
| `b04065d8cfbe81eeea2c4f2ac2c74e36519340e5336f3c77e3f9f119a5178ef1` | 23968 | `lib/wordlist/ko.json` |
| `c5ee805b2e1cc8e40f48e7bff4a119b0893b0cda15e7d25029a1b58885b8ad32` | 22484 | `lib/wordlist/pt-BR.json` |
| `ac94c8e5ab7bf84c0100e2a01ebeaff56ef7021e52063b955a9efb48a9231e0a` | 29169 | `lib/wordlist/ru.json` |
| `750284d60f02c7d73f3cf70b9e57e59ceef74143b52dc83dc79a16bf2d8dadd4` | 492896 | `lib/wordlist/test-vectors.json` |
| `aa9077422188aaa8ed19cfcf0c3ac76b0982b5a2ed34c063378bc0c3026c641c` | 22342 | `lib/wordlist/tr.json` |
| `66e5e1e4dfbd89abf8a7540f47111efa7e3ae83b304ce0207469f0e3ddd43781` | 27768 | `lib/wordlist/vi.json` |
| `1ed284299b82b04e4568b65722a56b75645a613dd5fa93cd029504b23e90bb5b` | 94453 | `lib/wordlist/zh.json` |
| `dcdc26553d3a34270818f51d550c9bdbfbf28b2677acb37dce02e8cb7485ff68` | 4565 | `login/en.html` |
| `35f190bae4b1ca1d6ac3b93030e07a7b57d623ebfe0291fc984f6cd1a5da2c08` | 4857 | `login/ja.html` |
| `ca48e1bf3af431f4db01c61ed71ae4fca486a5783b07bc22a563072c6c4dd91d` | 1053 | `manifest.webmanifest` |
| `aebe74828186038610ba39deff04c40351898037edab875197300a4fac2e0923` | 12249378 | `media/arpass-intro-en.mp4` |
| `2864dbe81a5ddc72bd8bcabf7de7610148e3e40800be42169d9e978a254b3f6b` | 95306 | `media/arpass-intro-poster.jpg` |
| `ba95cad5a674dd073dbf2994c322b45a62afccbe1e324b151e59224dec32a352` | 12646967 | `media/arpass-intro.mp4` |
| `93c9a4705532e61f864a525970c08951e4fa637be86b12a4f5e6c9e22147657e` | 164700 | `og-card.png` |
| `a0307310f3788643759c524e162b1e662d282c3c925abedc0285197aaa487523` | 1782 | `pay-cancel.html` |
| `c5c4d08fdafaf7416dc0643a1d4754af99dd4938fd46c951089f69ddf1357378` | 2493 | `pay-success.html` |
| `7584801d0f09892d2e7715a840a7406aab21b0db7cf389903c3359f405156155` | 8751 | `pricing.html` |
| `543a82cd06436f4c895fd73b894a46c77f63bab4bf2e1f129426fecf6dfc1e51` | 28371 | `privacy.html` |
| `2019d633684c2fbb2482b92ce08a39bd1f35d448100aba39ee3450c0f1899191` | 6146 | `pt-BR/download.html` |
| `bd9c3a07a891136ad47e1c24cc8b99d5a5fb971ab97ea15051e285361677b7de` | 74297 | `pt-BR/help.html` |
| `6bb7805eb7c1c6a995be96f1e5179c92813dcb1fcab7b13727d55c91eee83d3f` | 91465 | `pt-BR/index.html` |
| `4d99cb71b68b5371a8b9b562cd5d108cdeedddad07347c71f38aceac97849c48` | 364 | `robots.txt` |
| `79db34b8a4e278b93eb8aeca5bfe0dc8ea71d419cb94f3ff1b69ae5651502cec` | 6779 | `ru/download.html` |
| `94e20fc60b85998194289a551010a7e12462c6a5b03e6e991d1b384d21ee7a34` | 107291 | `ru/help.html` |
| `d0e6ab88ec7ec3ef3163b65329e401dfaf69f53427e39d5ed7c7097363a909ba` | 108755 | `ru/index.html` |
| `74ced32199fc43cee7936d89a2e41872c3269f130e2477cfcd22ff253d5bf31a` | 31855 | `security.html` |
| `7d442b6357bcf026f66e112025e912f79d98b3302690e39e4455e5c91cc4232e` | 249314 | `sitemap.xml` |
| `ea3b5e26c02118d8475b94c61ed4c47f8516d26dc7a3f481cb40ce4a30ded32b` | 7427 | `sw.js` |
| `33f6731adcb76de32e27d75df1cf954b32cc062b8ef411fb896553bfd8feb0ad` | 19037 | `terms.html` |
| `ed8d9d2782dabb39f15fafe78789507c6e60067f2103d0b0ee58a532b3b4d193` | 12930 | `tokushoho.html` |
| `ebe9b8e778eb0a447c4cc495845a7604e690302b40f1d052ff4e3f770cf9dc5e` | 6290 | `tr/download.html` |
| `1392909886f13d15069fd7a748ab4d85ac681a807e2ea586a825318e5ade17ce` | 75261 | `tr/help.html` |
| `7d04cbeae546594fcd5c764821041363c0dbaf1a0f55e7ba0154f1c73d04e072` | 91624 | `tr/index.html` |
| `4a1c5561d2df761f43ced428b084bca1e1de916f4f7b61b59dde88641d8bb713` | 6342 | `vi/download.html` |
| `3612126c262446bd6ce7d185d42238632f8742aea0a8e9727248da9610df9c4e` | 80171 | `vi/help.html` |
| `7f6f53c5aba697a238c6ff949cd0a1f4d69cf33bfe0e3c2ac86ad6c8aaf6e50c` | 95916 | `vi/index.html` |
| `794f19682eeee2f9ff2a52bcddf420ca1219c3fdd6e2ae68190efd6ec640e58e` | 6108 | `zh-CN/download.html` |
| `c2b4a14dd01f5fd91347102c3169c9366a01d0a1c92f42d796f146813639d9a0` | 67047 | `zh-CN/help.html` |
| `cc69ddcfacb1230a1da60c81b882ef034b38d5965c7448c128cb54abe1ebca34` | 87443 | `zh-CN/index.html` |
| `eda081e7318cd51df9aea81626c4d95b9ec17eaec1506e5ff154ecd1122a7f5f` | 6132 | `zh-TW/download.html` |
| `daf4e7ce0f6a7508ea0cd738ded912b5705d1cfed0680e78aff30d46e7c52c17` | 67018 | `zh-TW/help.html` |
| `5faf6345f483244701e78b246a9e8913eb4432cde3db2fa60f64907b9254a474` | 87549 | `zh-TW/index.html` |
