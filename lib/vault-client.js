// ============================================================================
// web/lib/vault-client-v5.js
//
// Arpass v5 ハイレベル vault クライアント。
//
// app.html / UI からはこのモジュールを叩く。内部的に:
//   - vault-crypto-v5.js (暗号操作)
//   - client-auth-v5.js  (API + Arweave 読み書き、外側暗号化込み)
//   - WebAuthn (PRF)
// を組み合わせて、ユーザー操作を vault 永続化につなぐ。
//
// 主な責務:
//   - createVault (新規アカウント作成 + 初回 Arweave 書き込み)
//   - unlock (Path AB / AC / BC) → セッション開始
//   - saveVault (差分書き戻し、credit 1 消費)
//   - addCredentialOnThisDevice (新端末追加、Recovery 必須)
//   - changePassword (Master 変更、Recovery 必須)
//   - reissueRecovery_caseA / caseB (Recovery 再発行 2 種)
//   - lockSession (メモリ上の秘密を全消去)
// ============================================================================

import {
  assertRustCryptoUsable,     // Stage 2 Phase C: WASM 不在なら解錠・作成の入口で止める (fail-closed)
  encryptVault,
  decryptVault,
  encryptVaultBusiness,
  decryptVaultBusiness,
  derivePMat,
  importRMatAsHandle,         // Stage 2c Stage D: rMat → Rust RMatKey opaque handle (= WASM 内)
  deriveOuterKeyFromRMat,     // Stage 2c Stage D: RMatKey → OuterKey handle (= WASM 派生)
  importOuterKeyAsHandle,     // Stage 2c Stage D3: raw 32 byte → OuterKey handle (= AB unlock 用)
  importK1RawAsHandle,        // Stage 2c Stage G3: raw 32 byte → K1Key handle (= business unwrap 用)
  // === Phase 7.2-B v2 ===
  generateEmpKeypair,
  deriveBusinessMekKeyV2,           // Phase 7.3-A.9 part 4: K2 HKDF base + K1 salt
  deriveBusinessMekHkdfKeyV2,       // Phase 7.3-A.9 part 4: K2 HKDF base + K1 salt
  eciesWrapForRecipient,
  deriveKMat,
  deriveKEK,
  addCredential,
  changePassword,
  changeRecovery_caseA,
  changeRecovery_caseB,
  replaceAllKeys,              // 2026-11-20: 「全部入れ替える」 (個人)
  encryptRecoveryWithMek,
  decryptRecoveryWithMek,
  encryptMasterWithMek,              // 2026-11-15: ドライブの中のマスターの写し
  decryptMasterWithMek,
  deriveSigningKeyFromHkdf,            // Stage2 B incr2: K2 handle → signing (admin pk 不変)
  importSigningKeyHandleFromSeed,      // 署名鍵 handle一本化: seed → SigningKey opaque handle
  unwrapEmpPrivAsHandleWithK2Handle,   // Stage2 B incr2: K2 handle → EmpPrivKey handle
  eciesUnwrapToK1Handle,               // Stage2 B incr2: ECIES → K1Key handle (生 K1 不在)
  deriveOuterKeyBytes,
  encodeUserIdV7,
  encodeUserIdV8,
  decodeUserIdV7,
  isUserIdV7,
  encryptVaultHwkey,
  decryptVaultHwkey,
  addHwkey,
  encodeKeyslot,
  decodeKeyslot,
  encodeUserIdHwkey,
  decodeUserIdHwkey,
  isUserIdHwkey,
  userIdForNativeAutofill,
  randomAppNameTag,
  deriveAppNameTag,
  deriveAllAppNameTags,
  deriveRMat,
  recoveryStringToHashHex,
  hashPublicKey,
  signRequest,
  credentialIdToHash,
  b64uEncode,
  b64uDecode,
  padPlaintext,
  unpadPlaintext,
  VAULT_FORMAT_V5,
  // 2026-11-09 素早い解錠 (設計書 §8)
  deriveUserIdKek,
  pMatFromFactors,
  quPublicKey,
  quSeal,
  quOpen,
  quSign,
  quKdfParamsHash,
} from "/lib/vault-crypto.js?v=0972c87e";
// 2026-07-12: 緊急パディングの singleton を app-main へ (ES module identity 罠回避のため
//   vault-client 経由で公開。re-export 構文はローカル束縛を作らないため import + export)
import { enableEmergencyPad, isEmergencyPadActive } from "/lib/vault-crypto.js?v=0972c87e";
export { enableEmergencyPad, isEmergencyPadActive };

import {
  readMeta,
  writeMeta,
  patchMeta,
  clearMeta,
  registerVault,
  signedFetch,
  getBalance,
  migrateAccount,
  fetchEnvelope,
  fetchServerVaultLatest,
  fetchServerVaultSlots,
  registerVaultUserIdTag,
  findLatestVaultTx,
  findLatestVaultTxAcrossTiers,
  findVaultTxHistory,
  writeEnvelope,
  writeRecordFile,
  fetchRecordFileBytes,
  getTxStatus,                 // 2026-11-19: アーカイブが Arweave で確定したかを見る
  writeKeyslot,
  fetchKeyslotBlob,
  lookupKeyslotTxid,
} from "/lib/client-auth.js?v=957c4e77";
// 2026-11-21: 解錠で開いたドライブが、 選ばれている profile のドライブと違うときの切り替え (_routeUnlockToDriveProfile)
import { getActiveProfileId, setActiveProfileId, createProfile, profileMeta, metaHasDriveMark, metaMatchesDrive, findProfileForDrive } from "/lib/profiles.js?v=3b8088da";  // sec-2026-07: 絶対パス化で cache-bust(?v=)対象にし、SW キャッシュに旧署名が残る罠を解消（app-main と同一モジュール実体に統一）

import {
  setRecordFileCache,
  getRecordFileCache,
  deleteRecordFileCache,
} from "./local-cache.js";

import {
  readQuState,
  writeQuState,
  patchQuState,
  activeQuProfileId,
  quEnrollApi,
  quChallengeApi,
  quEvalApi,
  quListApi,
  quRevokeApi,
  quRevokeAllApi,
  quRenameApi,
} from "/lib/quick-unlock.js?v=0d45771c";
// 2026-11-17: 登録されている端末の一覧に、 パスキーの保管場所 (AAGUID など) を出すための部品
import { passkeyStoreInfo, registrationEnv } from "/lib/passkey-stores.js?v=41371abe";

import {
  // Stage 2c Stage G4 v2 (2026-06-06): Rust handle path
  generateBekHandleViaRust,
  encryptWithBekHandle,
  decryptWithBekHandle,
  wrapBekWithMekHandle,
  unwrapBekWithMekHandle,
  generateChunkKeyHandle,      // 2026-11-19: Records のアーカイブ (v4) のチャンク鍵
} from "/lib/vault-crypto.js?v=0972c87e";
// 2026-11-19: Records のアーカイブ (records.chunks) の暗号。 v3 / v4 の違いと、 包み直しとの関係は records-chunk.js の説明。
import {
  CHUNK_SCHEMA_V4,
  CHUNK_PENDING_GIVE_UP_MS,
  isPendingChunk,
  chunkKeyMissing,
  sealChunkV4,
  decryptChunk,
  unwrapArchivedBek,
  classifyChunkLoadError,
  prepareArchivesForKeyChange,
  legacyChunksNeedingCheck,
  readChunkVerified,
  chunksWaitingForK1,
  widenChunkRange,
} from "/lib/records-chunk.js?v=d76060e5";

// ---------------------------------------------------------------------------
// セッション (in-memory secrets, lockSession で消える)
// ---------------------------------------------------------------------------

let _session = null;
/*
  _session shape:
    {
      vault:           object,             復号済み vault データ
      mek:             null,               Stage 2: 生 MEK は持たない (常に null)
      mekKey:          MekKey handle,      本体 / records 鍵の wrap に使う MEK (Business は HKDF(K1,K2))
      mekHkdfKey:      MekKey handle|null, sub-key 派生用の HKDF base
      k2Handle:        MekKey handle|null, Business の K2 (envelope.w が wrap している secret)
      outerKeyBytes:   Uint8Array(32),     外側 AES-GCM 鍵 (rMat 直接派生、Phase 7.0w-AR)
      appNameTag:      {name,value},       Arweave タグ (name/value 両方 rMat 派生)
      recoveryMaterial: Uint8Array(32) | null,
                       null は Path AB unlock で Recovery 未入力なときの値
                       (rotation や addCredential で必要なら別途入力させる)
      signingState: {
        signingPrivateKey: CryptoKey,
        signingPublicKey:  CryptoKey,
        publicKeyRaw:      Uint8Array(65),
        publicKeyJwk:      object,
      },
      currentCredIdHash: string | null,    この端末の Passkey 識別子
      currentCredentialId: Uint8Array | null,
      latestTxId:      string | null,
      lastEnvelope:    object,             直近の v5 envelope (saveVault 時に wrap を流用)
    }
*/

export function isUnlocked() { return !!_session; }
export function currentVault() { return _session?.vault ?? null; }

// Phase 7.1: mode detection helpers
export function currentVaultMode() { return _session?.vault?.mode ?? "personal"; }
export function isPersonalMode() { return currentVaultMode() === "personal"; }
export function isBusinessMode() { return currentVaultMode() === "business"; }
export function isAdminMode()    { return currentVaultMode() === "admin"; }
export function currentCompanyId() { return _session?.vault?.companyId ?? null; }

/**
 * Phase 7.0w-AP: session 内 mek を使って vault.encryptedRecovery (v2 文字列形式)
 * を復号し、原 Recovery 文字列 ("RS1-XXXX-...") を返す。
 *
 * - encryptedRecovery が未設定 or legacy v1 形式 (rMat) → null を返す
 * - session が無い (locked) → null を返す
 * - 復号失敗 → throw
 *
 * caller (UI) は biometric ゲートで認証成功後にこの関数を呼ぶ。
 */
export async function getDecryptedRecoveryFromVault() {
  if (!_session) return null;
  // Phase 7.2-B (α): business mode でも社員自身が Recovery を保管する設計に
  //   変更されたので、 取り出しを許可 (= Personal mode 同様)。
  //   (旧 Phase 7.1-R では admin 集約保管前提だったため block していた。)
  const er = _session.vault?.encryptedRecovery;
  if (!er || er.v !== 2) return null;
  // 修正(recovery K1非依存化): encryptedRecovery は K2 由来鍵で保護される。
  //   business は K2 (k2Handle/k2HkdfKey)、 personal は mek(=K2) で復号。
  //   (旧: business で mek=HKDF(K1,K2) を使い、 transition/rotation で K1 が変わると tag mismatch で
  //    再表示不能だった。)
  const mekArg = _recoveryKeyBase();
  if (!mekArg) throw new Error("session に Recovery 保護鍵 (K2/mek) が無い");
  return await decryptRecoveryWithMek(er, mekArg);
}

/**
 * Phase 7.0w-AP: session に recoverySecret 文字列を後から注入する用。
 * 「Recovery を vault に保存」UI で user が紙から手入力した時に呼ぶ。
 * その後 saveVault を呼ぶと opportunistic inject が encryptedRecovery を vault に書く。
 */
export async function setRecoverySecretInSession(recoveryString) {
  if (!_session) throw new Error("locked");
  if (typeof recoveryString !== "string" || recoveryString.length < 4) {
    throw new Error("recoveryString invalid");
  }
  _session.recoverySecret = recoveryString;
  // Phase 7.3-A.9: rMatHkdfKey 未設定なら derive → raw は即破棄。 session には CryptoKey のみ。
  // Phase 7.4.1: raw fallback 廃止 — derive 失敗時は throw (修復可能ならエラー surface する方が安全)
  if (!_session.rmat) {
    const rMatRaw = deriveRMat(recoveryString);
    try {
      // appNameTag/outer は下の RMatKey handle で派生する (CryptoKey は廃止)。
      // Stage 2c Stage D: Rust RMatKey opaque handle も並列 populate (= consumer は後続 stage で移行)。
      //   try-catch 内、 失敗しても既存 path に影響なし (= rMatHkdfKey はもう作られている)。
      //   Rust crypto core 未 load 時は null 返却で _session.rmat は undefined のまま。
      try {
        const rmat = await importRMatAsHandle(rMatRaw);
        if (rmat) {
          _session.rmat = rmat;
          // Stage 2c Stage D2: outerKey handle を派生して cache (= consumer 1 つで使用)。
          // WASM 内部派生 → JS heap 経由ゼロ。 失敗時は undefined のまま。
          try {
            _session.outerKeyHandle = deriveOuterKeyFromRMat(rmat);
          } catch (e2) {
            console.warn("[arpass Stage 2c-D2] outerKeyHandle derive skipped:", e2?.message || e2);
          }
        }
      } catch (e) {
        console.warn("[arpass Stage 2c-D] RMatKey handle populate skipped:", e?.message || e);
      }
    } finally {
      rMatRaw.fill(0);
    }
  }
}

/**
 * Phase 7.0w-AP fix.4: session に recoverySecret を設定し、即座に
 * vault.encryptedRecovery (v=2 形式) を in-memory で inject する。
 * Arweave 書込は行わない (caller が scheduleSave を呼んで遅延 save する設計)。
 *
 * これによって:
 *   - 即座に vault に encryptedRecovery が乗る → 直後に Show Recovery を
 *     再度押しても paper modal 出ない
 *   - 編集バッジ 'dirty' で表示される (scheduleSave 経由)
 *   - 続けてエントリ操作するもよし、即座バッジクリックで save するもよし、
 *     ロックで flush するもよし — 1 write に bundle される
 */
export async function injectEncryptedRecoveryNow(recoveryString) {
  if (!_session) throw new Error("locked");
  await setRecoverySecretInSession(recoveryString);
  // Stage 2 A-3: 旧実装は _session.mek (handle 化後は常に null) を渡して throw していた。
  const base = _recoveryKeyBase();
  if (!base) throw new Error("session に Recovery 保護鍵 (K2/mek) が無い");
  _session.vault.encryptedRecovery = await encryptRecoveryWithMek(recoveryString, base);
}
// Phase 7.0w-AR: currentVaultId() を削除 (vault-id 概念廃止、UI 露出も削除)
export function currentLatestTxId() { return _session?.latestTxId ?? null; }
export function currentRestoredFromHistory() { return _session?.restoredFromHistory ?? null; }
export function currentCredIdHash() { return _session?.currentCredIdHash ?? null; }
export function hasRecoveryInSession() { return !!_session?.recoveryMaterial; }

// ── 2026-07-13: history フォールバック セッションの「最新を再試行」を賢くする ──
//   従来の retry ボタンは location.reload() だけで、 この端末の wrap が最新版に
//   無い場合は「reload→ロック→解錠→また同じフォールバック」の無限ループになった。
//   ここで「本当の最新」を取得し outer 復号して、 この端末の wrap 有無を判定する:
//     ・wrap あり  → 一時的な取得失敗だった (= Turbo 伝播待ち等)。 reload で解錠可能。
//     ・wrap なし  → reload しても永久に開けない。 Master + Recovery 再登録を案内。
//   ※ 暗号化 blob の中身 (エントリ本文) は復号しない。 wrap ハッシュ (w.b[].h / w.c[].h)
//     は outer 層だけで読めるため、 この判定に Master/Passkey は不要。
function _wrapHashSet(env) {
  const s = new Set();
  try { (env?.w?.b || []).forEach((w) => { if (w && w.h) s.add(w.h); }); } catch (_) {}
  try { (env?.w?.c || []).forEach((w) => { if (w && w.h) s.add(w.h); }); } catch (_) {}
  return s;
}

export async function retryLatestForRestoredSession() {
  if (!_session) return { status: "locked" };
  const restored = _session.restoredFromHistory;
  if (!restored) {
    // フォールバック中でない → 通常の refresh を試みる
    try {
      const r = await refreshFromServerLatest();
      return { status: r?.refreshed ? "refreshed" : "nochange" };
    } catch (e) { return { status: "fetch_failed", message: e?.message }; }
  }
  const latestTxId = restored.latestTxid;
  let envelope = null;
  try {
    const r = await fetchEnvelope(latestTxId, (_session.outerKeyHandle ?? _session.outerKey ?? _session.outerKeyBytes));
    envelope = r?.envelope;
  } catch (e) {
    // outer 復号すら失敗 = 別 outerKey を指す cross-talk か、 まだ伝播していない。
    return { status: "fetch_failed", latestTxId, message: e?.message };
  }
  if (!envelope) return { status: "fetch_failed", latestTxId };
  const present = _wrapHashSet(envelope).has(_session.currentCredIdHash);
  // wrap あり → 今なら開ける (reload で再解錠)。 wrap なし → ループ回避、 復旧導線へ。
  return present ? { status: "retryable", latestTxId } : { status: "device_missing", latestTxId };
}

/** メモリ上の秘密を全消去。localStorage の meta は残す (秘密値は含まない — appNameTag 等)。 */
export function lockSession() {
  _dropPendingMigration();   // 2026-11-20: 口座の移し替え待ちは、 古い署名鍵と一緒に捨てる (ロックしたら続きはできない)
  _wipeQuPending();  // 素早い解錠の登録待ちの値 (pMat / userIdKek / PRF) も消す
  if (_session) _session.archive = null;   // 2026-11-19: 読み込んだアーカイブの記録 (平文) も捨てる
  _quCreateHold = null;   // 作成直後の値づくりが終わっていなくても、 ロックしたら提案しない (session が無いので持たない)
  if (_session) {
    // Stage 2 Phase B: MEK は handle のみ (_session.mek は常に null)。
    // Phase 2-H2-b: mekKey が MekKey handle ならば free() 必須 (= WASM heap 解放)
    if (_session.mekKey && typeof _session.mekKey.free === "function") {
      try { _session.mekKey.free(); } catch (_) { /* swallow */ }
    }
    _session.mekKey = null;        // Phase 7.3-A.7b: CryptoKey は GC 任せ、 handle は上で free 済
    // Phase 2-H4-full F4: k2Handle (Rust MekKey handle) も free
    if (_session.k2Handle && typeof _session.k2Handle.free === "function") {
      try { _session.k2Handle.free(); } catch (_) { /* swallow */ }
    }
    _session.k2Handle = null;
    // Phase 2-H4-full F7-C step 1: mekHkdfKey が MekKey opaque handle の場合 free
    //   (= refreshFromServerLatest 経由で handle が入る可能性。 CryptoKey の場合は no-op)
    if (_session.mekHkdfKey && typeof _session.mekHkdfKey.free === "function") {
      try { _session.mekHkdfKey.free(); } catch (_) { /* swallow */ }
    }
    _session.mekHkdfKey = null;    // Phase 7.3-A.7b: 同上
    _session.rMatHkdfKey = null;   // Phase 7.3-A.8 part 2: 同上
    if (_session.rmat && typeof _session.rmat.free === "function") {
      try { _session.rmat.free(); } catch (_) { /* swallow */ }
    }
    _session.rmat = null;          // Stage 2c Stage D: RMatKey handle 解放
    if (_session.outerKeyHandle && typeof _session.outerKeyHandle.free === "function") {
      try { _session.outerKeyHandle.free(); } catch (_) { /* swallow */ }
    }
    _session.outerKeyHandle = null; // Stage 2c Stage D2: OuterKey handle 解放
    // Stage 2c Stage G1: 後続 stage で populate される handle 群の cleanup 足場
    //   (= G3: k1Handle 経路、 G4: bekHandle 経路)。 G2 の mekHandle は Stage 2 Phase B で廃止
    //   (生 mek からの並列 populate だったため。 MEK は mekKey / mekHkdfKey の handle のみ)。
    if (_session.k1Handle && typeof _session.k1Handle.free === "function") {
      try { _session.k1Handle.free(); } catch (_) { /* swallow */ }
    }
    _session.k1Handle = null;      // Stage 2c Stage G3 (= 予定): K1Key handle
    if (_session.bekHandle && typeof _session.bekHandle.free === "function") {
      try { _session.bekHandle.free(); } catch (_) { /* swallow */ }
    }
    _session.bekHandle = null;     // Stage 2c Stage G4 (= 予定): BekKey handle (per-record)
    if (_session.outerKeyHandle && typeof _session.outerKeyHandle.free === "function") {
      try { _session.outerKeyHandle.free(); } catch (_) { /* swallow */ }
    }
    _session.outerKeyHandle = null;
    _session.outerKey = null;      // Phase 7.3-A.8 part 2: 同上
    if (_session.recoveryMaterial) _session.recoveryMaterial.fill(0);
    // Phase 7.0w-AR: outerKeyBytes も zeroize (AES-GCM 鍵そのもの)
    if (_session.outerKeyBytes) _session.outerKeyBytes.fill(0);
    if (_session.signingState?.publicKeyRaw) _session.signingState.publicKeyRaw.fill(0);
    _session.recoverySecret = null;
    // Phase 7.2-B v2: empPrivKey は CryptoKey なので GC 任せだが、参照消去
    // Phase 2-F8 step 3a: EmpPrivKey handle の free
    if (_session.empPrivHandle && typeof _session.empPrivHandle.free === "function") {
      try { _session.empPrivHandle.free(); } catch (_) {}
    }
    _session.empPrivHandle = null;
    _session.empPrivKey = null;
    // Phase 7.2-B v2: admin K1 zeroize
    if (_session.k1) _session.k1.fill(0);
    if (_session.k1History) {
      for (const v of _session.k1History.values()) v.fill(0);
      _session.k1History.clear();
    }
    // Phase 7.2-B v2.4: old K1 由来 real_MEK cache の zeroize
    if (_session._oldRealMekCache) {
      for (const m of _session._oldRealMekCache.values()) {
        if (m && typeof m.free === "function") { try { m.free(); } catch (_) {} }
        else if (m && typeof m.fill === "function") m.fill(0);
      }
      _session._oldRealMekCache.clear();
    }
  }
  _session = null;
}

/**
 * Phase 7.1-R (security): business mode signup の deposit 完了直後に、
 * Recovery を session メモリから purge する。社員端末は Recovery を
 * 持ち続けないことが設計原則 (退社後 memorize 防止)。
 *
 * 残るのは MEK / outerKeyBytes / signingState — これらは vault 操作に必須で、
 * lockSession 時 (= タブ閉じる、明示 logout) に消える。
 *
 * 注: MEK が残っていても、admin から再 deposit してもらわない限り Recovery
 * 文字列自体は復元不能 (= encryptedRecovery が vault にない + recoverySecret null)。
 */
export function _purgeRecoveryFromSession() {
  if (!_session) return;
  if (_session.recoveryMaterial) _session.recoveryMaterial.fill(0);
  _session.recoveryMaterial = null;
  _session.recoverySecret = null;
}

// Stage2 Business Phase B incr2: K2 MekKey opaque handle から signing state を構築。
//   deriveSigningKeyFromHkdf(k2Handle) → SigningKey opaque handle。 publicKeyRaw は raw 経路と
//   bit-identical (Rust test test_mek_derive_signing_key_equivalent_to_explicit_hkdf_path 担保)
//   = admin pk 不変 (F7 トラップ回避)。 (生 mek 入力版 buildSigningState は Stage 2 Phase B で撤去)
async function buildSigningStateFromHandle(k2Handle) {
  const sk = await deriveSigningKeyFromHkdf(k2Handle);  // {privateKeyRaw, publicKeyRaw, handle}
  // fallback 撤去: SigningKey opaque handle 必須。
  if (!sk.handle || typeof sk.handle.ecdsa_sign !== "function")
    throw new Error("buildSigningStateFromHandle: SigningKey handle 必須 (Rust)");
  return {
    signingPrivateKey: sk.handle,
    signingPublicKey: null,
    publicKeyRaw: sk.publicKeyRaw,
    publicKeyJwk: sk.publicKeyJwk ?? null,
  };
}

// Phase 7.1-AC: 新端末が device-add コード redeem に使う ephemeral signing state を生成する。
// ECDSA P-256 (Web Crypto) で完全に新規 keypair を作り、署名鍵 + 公開鍵 raw を返す。
// 同時に ECIES 復号用の private scalar (32-byte raw) も同梱する。
//   - signingPrivateKey: 既存 signedFetch が使う CryptoKey
//   - publicKeyRaw:      X-Public-Key ヘッダに乗せる 65-byte uncompressed
//   - eciesPrivateRaw:   admin から ECIES で来た payload を decrypt するため 32-byte raw scalar
export async function generateEphemeralSigningState() {
  // 署名鍵 handle一本化: ephemeral 署名鍵を Rust SigningKey opaque handle で生成 (CryptoKey 不使用)。
  //   signingPrivateKey = SigningKey handle (signRequest が ecdsa_sign で署名)。
  //   eciesPrivateRaw = handle.private_key_raw() (= 32-byte scalar、 admin ECIES payload 復号用、
  //   publicKeyRaw と同一 keypair なので ECDH 整合)。 Rust 未ロード時のみ WebCrypto fallback。
  const seed = crypto.getRandomValues(new Uint8Array(48));  // ランダム seed → ephemeral keypair
  const handle = importSigningKeyHandleFromSeed(seed);     // SigningKey opaque handle or null
  seed.fill(0);
  if (!handle) {
    throw new Error("generateEphemeralSigningState: Rust crypto core (SigningKey) 必須");
  }
  const publicKeyRaw = new Uint8Array(handle.public_key_raw());   // 65-byte uncompressed
  const eciesPrivateRaw = new Uint8Array(handle.private_key_raw()); // 32-byte scalar
  return { signingPrivateKey: handle, publicKeyRaw, eciesPrivateRaw };
}

// ---------------------------------------------------------------------------
// Phase 7.2-B: Business mode server-wrap helpers
// ---------------------------------------------------------------------------

// Phase 7.2-B v2: _fetchServerPubkey / _serverPubkeyCache は v1 ws field 用、 v2 では削除


/**
 * Phase 7.2-B v2: /api/corp/fetch-enc-k1 を呼んで自分用 enc_K1 blob を取得。
 * 内部は CORP_KEK 層が server で剥がされ、 ECIES wrap 状態の blob が返る。
 * caller が emp_priv で eciesUnwrapForRecipient して K1 raw を取り出す。
 *
 * @param {object} signingState  社員の current signing state (= signedFetch 認証用)
 * @param {object} [opts] { version: <int> } 旧 version 取得用
 * @returns {Promise<{ eph_pub, iv, ct, k1Version, isDeprecated }>}
 */
async function _fetchEncK1V2(signingState, opts = {}) {
  const url = opts.version != null
    ? `/api/corp/fetch-enc-k1?version=${encodeURIComponent(opts.version)}`
    : "/api/corp/fetch-enc-k1";
  const r = await signedFetch(url, "GET", null, signingState);
  const body = await r.json().catch(() => ({}));
  if (!r.ok) {
    const err = new Error(body?.error || `fetch-enc-k1 failed: ${r.status}`);
    err.code = body?.code || "fetch_error";
    err.status = r.status;
    throw err;
  }
  if (!body.ok) {
    const err = new Error(body?.error || "fetch-enc-k1 returned not-ok");
    err.code = body?.code || "server_error";
    throw err;
  }
  return body;  // { eph_pub, iv, ct, k1Version, isDeprecated }
}

/**
 * Phase 7.2-B v2: 自分の emp_pubkey を server に登録 (= signup 直後 / 機種追加時)。
 */
async function _registerEmpPubkeyV2(empPubKeyJwk, signingState) {
  const r = await signedFetch("/api/corp/register-pubkey", "POST",
    { pubkey: empPubKeyJwk }, signingState);
  const body = await r.json().catch(() => ({}));
  if (!r.ok || !body.ok) {
    const err = new Error(body?.error || "register-pubkey failed");
    err.code = body?.code || "register_error";
    throw err;
  }
  return body;
}

/**
 * Phase 7.2-B: envelope.m === "business" なら server から K1 を fetch して
 *   decryptVaultBusiness で復号、 そうでなければ従来通り decryptVault。
 *
 * 注意: business envelope は signing identity が K2 由来になるので、 unlock 後に
 *   build される signing key も K2 ベース。 caller (openSession) は businessK2 を
 *   セッションに保存して、 saveVault でも同じ signing identity を維持する。
 *
 * @param {object} envelope
 * @param {object} factors  { password?, prfOutput?, recoveryMaterial?, credIdHash? }
 * @returns {Promise<{ vault, mek, signingKey, path, businessK2: Uint8Array|null }>}
 */
/**
 * Phase 7.2-B (α): server hint で指定された txid を retry/wait で fetch する。
 *   Turbo bundler の propagation を待つ。 server が「これが latest」 と言っている以上、
 *   GraphQL fallback で古い tx を拾うのは設計上 incorrect。
 *
 * @param {string} txid          server hint の権威 txid
 * @param {Uint8Array} outerKey  outer 復号鍵
 * @param {function} [onProgress] (attempt, totalAttempts) コールバック (= UI 更新用)
 * @returns {Promise<{envelope: object} | null>}
 */
async function _fetchServerHintedWithRetry(txid, outerKey, onProgress = null) {
  const delays = [500, 1500, 3000, 6000, 10000];  // 計 21 秒、 5 retry
  const total = delays.length + 1;
  for (let attempt = 0; attempt < total; attempt++) {
    try {
      onProgress?.(attempt + 1, total);
      const r = await fetchEnvelope(txid, outerKey);
      if (r?.envelope) return r;
    } catch (e) {
      console.warn(`[fetch-hint] attempt ${attempt + 1}/${total} failed:`, e?.message);
    }
    if (attempt < delays.length) {
      await new Promise(res => setTimeout(res, delays[attempt]));
    }
  }
  return null;
}

async function decryptVaultAuto(envelope, factors) {
  // envelope v7 増分2: hwkey モード (YubiKey 専用) は専用復号経路。
  if (envelope?.m === "hwkey") {
    return await decryptVaultHwkey(envelope, factors?.prfOutput, factors?.credIdHash ?? null);
  }
  if (envelope?.m === "business") {
    const cid = envelope.cid;
    if (!cid) throw new Error("business envelope に cid (companyId) が無い");

    // v2 envelope は w_emp を持つ。 v1 (ws field) は廃止。
    if (!envelope.w_emp) {
      throw new Error("business envelope に w_emp が無い (= v1 envelope.ws は廃止、 vault re-create が必要)");
    }

    // Phase 7.2-B v2 unlock 順序:
    //  (1) factor → K2
    //  (2) K2 → emp_priv (w_emp 復号)
    //  (3) K2 → signing key
    //  (4) signing で /api/corp/fetch-enc-k1 → enc_K1 blob
    //  (5) emp_priv で ECIES unwrap → K1
    //  (6) HKDF(K1, K2) → real_MEK → body 復号

    // (1)+(6) は decryptVaultBusiness が内部でやる。ただし emp_priv 取得と K1 取得は
    // ここで先行して行う必要がある (= decryptVaultBusiness は k1Bytes を受け取る前提)。

    // (1) K2 を MekKey handle で取り出す (= 生 K2 を JS heap に出さない)。 開けなければ
    //   passkeyWrapPresent 付きで throw (unlock-AB が Master 違いを区別する、 #161)。
    //   以後 emp_priv / signing / K1 を handle 経由で導出。
    const k2Handle = await _extractK2HandleFromBusinessEnvelope(envelope, factors);

    // (2) emp_priv を K2 handle で復号 (= 生 K2 不在、 CryptoKey 不使用)
    let empPrivHandle = null;
    try {
      empPrivHandle = await unwrapEmpPrivAsHandleWithK2Handle(k2Handle, envelope.w_emp);
    } catch (e) {
      throw new Error(`w_emp unwrap (handle) failed: ${e?.message}`);
    }
    if (!empPrivHandle) throw new Error("emp_priv handle could not be derived from k2 handle");

    // (3) K2 由来の signing state を一時構築 (admin pk 不変 = F7 トラップ回避)
    const tempSigning = await buildSigningStateFromHandle(k2Handle);

    // Phase 7.2-B v2.2: k1Pending mode — K1 fetch を skip、 ZERO_K1 で body 復号
    if (envelope.k1Pending) {
      const zeroK1 = new Uint8Array(32);
      const result = await decryptVaultBusiness(envelope, factors, zeroK1);
      return {
        ...result,
        empPrivKey: result.empPrivKey ?? null,
        empPrivHandle: empPrivHandle ?? result.empPrivHandle ?? null,
        k1Version: null,
        k1Pending: true,
      };
    }

    // (4) server から自分用 enc_K1 を取得
    let encK1;
    try {
      encK1 = await _fetchEncK1V2(tempSigning);
    } catch (e) {
      if (e.code === "pending_k1_distribution") {
        // Phase 7.2-B v2.6 hotfix: 404 は次の 2 ケースありえる:
        //   (a) corp:<cid>:member:<pkH> 存在、 status=pending_k1 → admin の配布待ち
        //   (b) corp:<cid>:member:<pkH> 不存在 (= signup の register-pubkey が silent fail)
        //   → admin の pending リストにも出ないため救済不能だった。
        // 対策: 念のため emp_pub の再登録を fire-and-forget で実行してから k1_pending を返す。
        //       (b) なら次回 admin reload で pending リストに出現 → K1 配布可能に。
        //       (a) なら no-op (idempotent)。
        if (envelope.emp_pub) {
          _registerEmpPubkeyV2(envelope.emp_pub, tempSigning)
            .then(() => console.log("[decryptVaultAuto] emp_pubkey self-heal on k1_pending succeeded"))
            .catch((err) => console.warn("[decryptVaultAuto] emp_pubkey self-heal failed:", err?.message));
        }
        const err = new Error("K1 が未配布です。Admin に「K1 配布」 を実行してもらってください。");
        err.code = "k1_pending";
        err.original = e;
        throw err;
      }
      throw e;
    }

    // (5)+(6) ECIES unwrap → K1 → body 復号。
    //   #3 (K1 version 対応): 現行 K1 で本体が開けない場合 (= K1 rotation で server version が
    //   進み、 本体は旧 version の mek で暗号化されている) は、 envelope.k1Version (legacy で
    //   k1Version 不在なら current-1..1) の K1 を deprecated store から fetch して再試行する。
    //   各試行は ECIES unwrap (handle 優先 / raw fallback) → decryptVaultBusiness。
    const _attemptUnwrapDecrypt = async (encK1Blob) => {
      const _k1Handle = await eciesUnwrapToK1Handle(empPrivHandle, encK1Blob);
      try {
        return await decryptVaultBusiness(envelope, factors, _k1Handle);
      } finally {
        if (_k1Handle && typeof _k1Handle.free === "function") { try { _k1Handle.free(); } catch (_) {} }
      }
    };

    const _serverK1Version = encK1.k1Version ?? null;
    let result = null;
    let usedK1Version = _serverK1Version;
    try {
      result = await _attemptUnwrapDecrypt(encK1);
    } catch (bodyErr) {
      // 現行 K1 で本体が開けない → 本体が書かれた version の K1 で再試行。
      let candidates = [];
      if (envelope.k1Version != null && envelope.k1Version !== _serverK1Version) {
        candidates = [envelope.k1Version];
      } else if (envelope.k1Version == null && _serverK1Version != null && _serverK1Version > 1) {
        // legacy (k1Version 不在): current-1 → 1 を降順に総当り (= deprecated に退避された旧 K1)。
        for (let vv = _serverK1Version - 1; vv >= 1; vv--) candidates.push(vv);
      }
      let healed = false;
      for (const ver of candidates) {
        let oldEncK1;
        try {
          oldEncK1 = await _fetchEncK1V2(tempSigning, { version: ver });
        } catch (_) { continue; }  // version_not_available / deprecated_not_found (TTL切れ)
        try {
          result = await _attemptUnwrapDecrypt(oldEncK1);
          usedK1Version = oldEncK1.k1Version ?? ver;
          healed = true;
          console.log("[decryptVaultAuto] K1 version fallback で復号成功: body v" + usedK1Version + " (server current v" + _serverK1Version + ")");
          break;
        } catch (_) { /* try next */ }
      }
      if (!healed) { throw bodyErr; }
    }

    return {
      ...result,
      empPrivKey: result.empPrivKey ?? null,         // handle 経路 (raw empPrivKey 廃止)
      empPrivHandle: empPrivHandle ?? result.empPrivHandle ?? null, // session で保持 (= 機種追加・rotation 等で再利用)
      k1Version: usedK1Version,            // 本体を開いた K1 の version
      _serverK1Version,                    // #3: server 現行 version (< なら transition 対象)
    };
  }
  // Personal / admin: 従来通り
  const result = await decryptVault(envelope, factors);
  return { ...result };
}



// Phase 7.2-B v2: _localUnwrapK1 (admin escrow fallback) は v1 specific のため削除

// Stage2 Business Phase B incr2 → Stage 2 Phase C: business envelope の w (= K2 の wrap) を factors で開き、
//   K2 を MekKey opaque handle で返す (kek.unwrap_mek、 生 K2 を JS heap に出さない)。 旧 raw 版
//   _extractK2FromBusinessEnvelope は撤去。 どの wrap も開かなければ throw し、
//   #161: この Passkey (credIdHash) 用の wrap が存在したか (passkeyWrapPresent) を error に載せる
//   (wrap はあるのに開かない = Passkey は正しく、 不一致はもう一方の factor = Master)。
async function _extractK2HandleFromBusinessEnvelope(envelope, factors) {
  const salt = b64uDecode(envelope.s);
  // 2026-11-09 素早い解錠 (設計書 §8): マスターの代わりに factors.pMat (32 byte) も受け取る。
  const haveP = !!factors?.password || (factors?.pMat instanceof Uint8Array && factors.pMat.length === 32);
  const haveK = factors?.prfOutput instanceof Uint8Array && factors.prfOutput.length >= 16;
  const haveR = factors?.recoveryMaterial instanceof Uint8Array && factors.recoveryMaterial.length >= 32;
  if ([haveP, haveK, haveR].filter(Boolean).length < 2)
    throw new Error("K2 extract: need at least 2 factors");
  const pMat = haveP ? await pMatFromFactors(factors, salt, envelope.kdfParams) : null;
  const kMat = haveK ? deriveKMat(factors.prfOutput) : null;
  const rMat = haveR ? factors.recoveryMaterial.slice(0, 32) : null;
  let passkeyWrapPresent = false;
  const tryUnwrap = async (m1, m2, which, w) => {
    const kek = await deriveKEK(m1, m2, which);
    try {
      return kek.unwrap_mek(b64uDecode(w.c), b64uDecode(w.i));
    } catch {
      return null;
    } finally {
      if (kek && typeof kek.free === "function") { try { kek.free(); } catch (_) {} }
    }
  };
  // Path AB → wrap_b
  if (pMat && kMat && envelope.w?.b?.length) {
    const candidates = factors.credIdHash
      ? envelope.w.b.filter((w) => w.h === factors.credIdHash)
      : envelope.w.b;
    if (factors.credIdHash && candidates.length > 0) passkeyWrapPresent = true;
    for (const w of candidates) {
      const h = await tryUnwrap(pMat, kMat, "kek_pk", w);
      if (h) return h;
    }
  }
  // Path AC → wrap_a
  if (pMat && rMat && envelope.w?.a) {
    const h = await tryUnwrap(pMat, rMat, "kek_pr", envelope.w.a);
    if (h) return h;
  }
  // Path BC → wrap_c
  if (kMat && rMat && envelope.w?.c?.length) {
    const candidates = factors.credIdHash
      ? envelope.w.c.filter((w) => w.h === factors.credIdHash)
      : envelope.w.c;
    if (factors.credIdHash && candidates.length > 0) passkeyWrapPresent = true;
    for (const w of candidates) {
      const h = await tryUnwrap(kMat, rMat, "kek_kr", w);
      if (h) return h;
    }
  }
  const err = new Error("K2 extract failed: no wrap opened");
  err.passkeyWrapPresent = passkeyWrapPresent;
  throw err;
}

async function aesGcmDecryptRaw(key, iv, ciphertext) {
  // Stage G9 hotfix (2026-06-06): deriveKEK が MekKey opaque handle (Rust) を返すように
  //   なって以降、 CryptoKey 前提の subtle.decrypt 直叩きでは handle を受け付けず壊れる。
  //   handle 検出して Rust path に dispatch。 Business 社員 unlock 全滅の真因 fix。
  if (key && typeof key.aes_gcm_decrypt === "function") {
    return key.aes_gcm_decrypt(iv, ciphertext, new Uint8Array(0));
  }
  throw new Error("aesGcmDecryptRaw: opaque handle 必須 (CryptoKey 廃止)");
}

/**
 * Phase 2-H2 (2026-06-06): aesGcmEncrypt の polymorphic 版。
 *   _session.mekKey の type 切替 (= CryptoKey → MekKey handle) に備え、
 *   saveVault body encrypt 等の raw 直叩きを廃止する。 handle 検出して
 *   Rust path に dispatch、 CryptoKey path はそのまま subtle.encrypt。
 */
async function aesGcmEncryptRaw(key, iv, plaintext) {
  if (key && typeof key.aes_gcm_encrypt === "function") {
    return key.aes_gcm_encrypt(iv, plaintext, new Uint8Array(0));
  }
  throw new Error("aesGcmEncryptRaw: opaque handle 必須 (CryptoKey 廃止)");
}


/**
 * Phase 7.3-A.9 part 2 → Stage 2 A-3: 変更系 (端末追加 / Master 変更 / Recovery 再発行) 用に、
 * lastEnvelope と factors (= AB/AC/BC) から envelope.w の secret (Personal / admin: MEK、
 * Business: K2) を **MekKey handle で** 取り出し直す。 生の secret は JS heap に出ない。
 * session の mekKey を流用せず factors から開き直すのは、 入力された Master / Recovery が
 * この vault のものかの確認を兼ねるため (誤っていればここで失敗し、 誤った鍵で wrap を作らない)。
 * caller が free() する。 session に保持しない。
 *
 * @param {object} factors  { password?, prfOutput?, recoveryMaterial?, credIdHash? }
 * @returns {Promise<object>} MekKey handle (caller が free)
 */
async function _deriveTransientSecretHandle(factors) {
  if (!_session?.lastEnvelope) throw new Error("session に lastEnvelope がない");
  const env = _session.lastEnvelope;
  if (env.m === "business") {
    // Business: envelope.w は K2 を wrap している (MEK = HKDF(K1, K2) は wrap 対象ではない)。
    return await _extractK2HandleFromBusinessEnvelope(env, factors);
  }
  const result = await decryptVault(env, factors);
  // 署名鍵 / HKDF base は session 側のものを使い続けるので破棄
  if (result.signingKey?.handle && typeof result.signingKey.handle.free === "function") {
    try { result.signingKey.handle.free(); } catch (_) {}
  }
  if (result.mekHkdfKey && typeof result.mekHkdfKey.free === "function") {
    try { result.mekHkdfKey.free(); } catch (_) {}
  }
  if (!result.mekKey || typeof result.mekKey.hkdf_derive_mek !== "function")
    throw new Error("_deriveTransientSecretHandle: MEK handle を取得できません (Rust crypto core 必須)");
  return result.mekKey;
}

// encryptedRecovery を保護する鍵の base。 getDecryptedRecoveryFromVault と同じ選択:
//   business は K2 handle (K1 rotation に影響されない)、 personal / admin / hwkey は MEK handle。
function _recoveryKeyBase() {
  if (!_session) return null;
  const isBiz = (_session.lastEnvelope?.m === "business") || !!_session.k2Handle;
  return isBiz ? (_session.k2Handle ?? null) : (_session.mekKey ?? _session.mekHkdfKey ?? null);
}

// ---------------------------------------------------------------------------
// 2026-11-15: ドライブの中のマスターの写し (vault.encryptedMaster、 設計書 7 章「3 を作る」)
//   形は Recovery の写しと同じ (vault-crypto.js の encryptMasterWithMek、 MEK から HKDF の専用の鍵)。
//   ・個人の通常モードだけ。 ビジネス・管理者・YubiKey モードには入れない (YubiKey にはマスターが無い)。
//   ・新しいドライブ: 作るときの書き込みに入れる (createVault)。
//   ・今あるドライブ: 余分な書き込みはしない。 マスターを打って最新の版を開けた (AB / AC) ときに写しを用意し
//     (_session.masterCopyPending、 暗号化済みの値だけを持つ)、 次のふだんの書き込み (saveVault) に一緒に入れる。
//   ・マスターか MEK が変わる書き込み (マスターの変更・Recovery の作り直し Case A / B) では、 同じ書き込みで作り直す。
//   ・消したら vault.masterCopyOff = true を残し、 自動では入れ直さない。 設定で打って入れ直したら印を外す。
//   ・見るときは、 パスキー 1 回で「写しが今のマスターか」も確かめる (revealMasterCopy)。 古ければ出さない。
// ---------------------------------------------------------------------------
function _masterCopyEligible() {
  if (!_session?.vault) return false;
  if (readMeta()?.mode === "hwkey") return false;
  const m = _session.lastEnvelope?.m;
  if (m === "business" || m === "hwkey") return false;
  if (_session.k2Handle) return false;
  return (_session.vault.mode ?? "personal") === "personal";
}
function _masterCopyBase() {
  return _masterCopyEligible() ? (_session.mekKey ?? _session.mekHkdfKey ?? null) : null;
}

// マスターを打って最新の版を開けたあと (AB / AC): 写しが無い・違う・壊れているなら、 次の書き込みに入れる写しを用意する。
//   打ったマスターそのものは持たない (暗号化した値だけ)。 失敗しても解錠は止めない。
async function _masterCopyAfterTyped(password, lang) {
  if (!_session) return;
  _session.masterCopyPending = null;
  try {
    const base = _masterCopyBase();
    if (!base || _session.vault.masterCopyOff === true || typeof password !== "string" || !password) return;
    let keepLang = null;
    const cur = _session.vault.encryptedMaster;
    if (cur) {
      try {
        const d = await decryptMasterWithMek(cur, base);
        if (d.master === password) return;   // 今のマスターの写しがもうある
        keepLang = d.lang;
      } catch (_) { /* 壊れた写しは作り直す */ }
    }
    _session.masterCopyPending = await encryptMasterWithMek(password, lang || keepLang || null, base);
  } catch (e) {
    console.warn("[master-copy] prepare skipped:", e?.message || e);
  }
}

// 写しに入っている言語 (作り直すときに引き継ぐ)。 読めなければ null
async function _masterCopyLang(base) {
  const cur = _session?.vault?.encryptedMaster;
  if (!cur || !base) return null;
  try { return (await decryptMasterWithMek(cur, base)).lang; } catch (_) { return null; }
}

/** 設定の画面用: { eligible, hasCopy, off, pending } (秘密は返さない) */
export function masterCopyStatus() {
  const eligible = _masterCopyEligible();
  return {
    eligible,
    hasCopy: eligible && !!(_session.vault.encryptedMaster || _session.masterCopyPending),
    off: eligible && _session.vault.masterCopyOff === true,
    pending: eligible && !!_session.masterCopyPending,
  };
}

// 2026-11-21: このセッションの Recovery (Passkey + Recovery で開いたときは session に文字列がある。 無ければ本体の写し)
//   から rMat を作る。 呼んだ側が使い終わったら 0 で消す。 取り出せなければ null
async function _sessionRMat() {
  let rs = typeof _session?.recoverySecret === "string" ? _session.recoverySecret : null;
  if (!rs) { try { rs = await getDecryptedRecoveryFromVault(); } catch (_) { rs = null; } }
  if (typeof rs !== "string" || !rs) return null;
  try { return deriveRMat(rs); } catch (_) { return null; }
}
function _freeDecrypted(r) {
  for (const h of [r?.mekKey, r?.mekHkdfKey, r?.signingKey?.handle, r?.k2Handle]) {
    if (h && typeof h.free === "function") { try { h.free(); } catch (_) {} }
  }
}
// 2026-11-21: この端末のパスキーに AB の包み (w.b) が無く、 BC の包み (w.c) だけがあるとき (別の端末でマスターが変えられた
//   あと、 この端末のパスキー + Recovery で開いた): マスターを Recovery で確かめる。 まずパスキー + Recovery (BC) で今の版が
//   開けること (パスキーの持ち主か) を、 次にマスター + Recovery (AC、 w.a) で開けること (今のマスターか) を見る。
//   個人の通常モードだけ (呼ぶ側が確かめる)。 { ok: true } / { ok: false, code: "stale" | "recovery_unavailable" | ... }
async function _verifyMasterWithRecovery(env, master, prfOutput, credIdHash) {
  const rMat = await _sessionRMat();
  if (!rMat) return { ok: false, code: "recovery_unavailable" };
  let pMat = null;
  try {
    let rb;
    try { rb = await decryptVault(env, { prfOutput, recoveryMaterial: rMat, credIdHash }); }
    catch (e) {
      if (/no wrap could be opened|no wrap opened/.test(e?.message || "")) return { ok: false, code: "passkey_not_enrolled" };
      throw e;
    }
    _freeDecrypted(rb);
    if (rb.path !== "BC") return { ok: false, code: "passkey_not_enrolled" };
    pMat = await derivePMat(master, b64uDecode(env.s), env.kdfParams);
    let ra;
    try { ra = await decryptVault(env, { pMat, recoveryMaterial: rMat }); }
    catch (e) {
      if (/no wrap could be opened|no wrap opened/.test(e?.message || "")) return { ok: false, code: "stale" };
      throw e;
    }
    _freeDecrypted(ra);
    return ra.path === "AC" ? { ok: true } : { ok: false, code: "stale" };
  } finally {
    rMat.fill(0);
    if (pMat) pMat.fill(0);
  }
}

/**
 * 「マスターを見る」: パスキー 1 回で、 写しを取り出し、 それが今のマスターか (lastEnvelope を AB で開けるか) も確かめる。
 *   古い写し (別の端末でマスターが変えられた) は出さない。 何も書き込まない。
 *   2026-11-21: この端末のパスキーに AB の包みが無く BC の包みだけがある (別の端末でマスターが変えられたあと、 パスキー +
 *   Recovery で開いた) ときは、 Recovery で確かめる (_verifyMasterWithRecovery。 via: "recovery")。 そのあと画面は
 *   「この端末のパスキーを登録し直す」を出す (マスターを変え直さずに済み、 ほかの端末に響かない)。
 *   履歴フォールバック (最新でない版) のセッションでは出さない (history)。
 * @returns {Promise<{ ok: true, master: string, lang: string|null, via: "passkey"|"recovery" } | { ok: false, code: string }>}
 *   code: "locked" | "not_eligible" | "history" | "no_copy" | "stale" | "copy_unreadable" | "passkey_not_enrolled" | "recovery_unavailable" | ...
 */
export async function revealMasterCopy() {
  if (!_session?.lastEnvelope) return { ok: false, code: "locked" };
  const base = _masterCopyBase();
  if (!base) return { ok: false, code: "not_eligible" };
  if (_session.restoredFromHistory) return { ok: false, code: "history" };
  // マスターで開いたあとの、 まだ書き込んでいない写し (今のマスター) があれば、 そちらを使う
  const cur = _session.masterCopyPending ?? _session.vault.encryptedMaster;
  if (!cur) return { ok: false, code: "no_copy" };
  let copy;
  try { copy = await decryptMasterWithMek(cur, base); }
  catch (_) { return { ok: false, code: "copy_unreadable" }; }
  const env = _session.lastEnvelope;
  const credIdHint = readMeta()?.credentialId ? b64uDecode(readMeta().credentialId) : null;
  const { credentialId, prfOutput } = await authenticateWithPasskey(credIdHint);
  let pMat = null;
  try {
    const credIdHash = await credentialIdToHash(credentialId);
    // この端末のパスキーに AB の包みが無い (別の端末でマスターが変えられたあと) なら、 Recovery で確かめる (BC の包みがあるとき)
    if (!(env.w?.b || []).some((w) => w.h === credIdHash)) {
      if (!(env.w?.c || []).some((w) => w.h === credIdHash)) return { ok: false, code: "passkey_not_enrolled" };
      const v = await _verifyMasterWithRecovery(env, copy.master, prfOutput, credIdHash);
      return v.ok ? { ok: true, master: copy.master, lang: copy.lang, via: "recovery" } : { ...v, via: "recovery" };
    }
    pMat = await derivePMat(copy.master, b64uDecode(env.s), env.kdfParams);
    let r;
    try { r = await decryptVault(env, { pMat, prfOutput, credIdHash }); }
    catch (e) {
      if (/no wrap could be opened|no wrap opened/.test(e?.message || "")) return { ok: false, code: "stale" };
      throw e;
    }
    for (const h of [r.mekKey, r.mekHkdfKey, r.signingKey?.handle]) {
      if (h && typeof h.free === "function") { try { h.free(); } catch (_) {} }
    }
    if (r.path !== "AB") return { ok: false, code: "stale" };
    return { ok: true, master: copy.master, lang: copy.lang, via: "passkey" };
  } finally {
    if (pMat) pMat.fill(0);
    _wipePrf(prfOutput);
  }
}

/**
 * 設定で打って確かめたマスター (verifyCurrentMaster が ok) を、 ドライブの写しとして入れる (入れ替える)。
 *   書き込みはしない (呼出側が scheduleSave で「未保存」の印を出し、 次の書き込みにまとめる)。 消した印も外す。
 *   appVault: 画面側が scheduleSave に渡す vault (session の vault と別のオブジェクトなら、 そちらにも入れる)。
 */
export async function setMasterCopyNow(password, lang = null, appVault = null) {
  if (!_session) throw new Error("locked");
  const base = _masterCopyBase();
  if (!base) throw Object.assign(new Error("not_eligible"), { code: "not_eligible" });
  const em = await encryptMasterWithMek(password, lang || null, base);
  for (const v of new Set([_session.vault, appVault].filter(Boolean))) {
    v.encryptedMaster = em;
    delete v.masterCopyOff;
  }
  _session.masterCopyPending = null;
}

/** 「ドライブからマスターを消す」: 写しを消し、 消した印を残す (自動では入れ直さない)。 書き込みは呼出側 (scheduleSave)。 */
export function removeMasterCopyNow(appVault = null) {
  if (!_session) throw new Error("locked");
  if (!_masterCopyEligible()) throw Object.assign(new Error("not_eligible"), { code: "not_eligible" });
  for (const v of new Set([_session.vault, appVault].filter(Boolean))) {
    delete v.encryptedMaster;
    v.masterCopyOff = true;
  }
  _session.masterCopyPending = null;
}

// ---------------------------------------------------------------------------
// 2026-11-21 (八巻さん「作って欲しい」): 解錠で開いたドライブが、 選ばれている profile (端末の記録) のドライブと違うとき、
//   選ばれている profile の meta に書かない。 その印を持つ profile がほかにあればそちらへ切り替え、 無ければ新しい
//   profile を作って切り替える (このあとの writeMeta / patchMeta / 素早い解錠の記録は切り替えた先に入る)。
//   選ばれている profile の meta が空・印の無い前の版のものなら、 今までどおりそこへ書く (切り替えない)。
//   解錠が通ったあと、 meta を書く前に呼ぶ。 印の決め方は profiles.js の metaMatchesDrive。
// ---------------------------------------------------------------------------
let _profileSwitchNotice = null;
/** 解錠で別のドライブの記録に切り替えたか (画面の一言用。 読んだら消える)。 { fromProfileId, toProfileId, created, via } | null */
export function takeProfileSwitchNotice() { const n = _profileSwitchNotice; _profileSwitchNotice = null; return n; }
function _profileKindForVault(vault) {
  const m = vault?.mode;
  if (m === "business") return { kind: "corp", companyId: vault?.companyId || null };
  if (m === "admin") return { kind: "admin", companyId: vault?.companyId || null };
  return { kind: "personal", companyId: null };
}
function _routeUnlockToDriveProfile(drive, vault, via) {
  let activeId = null;
  try { activeId = getActiveProfileId(); } catch (_) { activeId = null; }
  if (!activeId) return null;
  const m = readMeta();
  if (!metaHasDriveMark(m) || metaMatchesDrive(m, drive)) return null;
  let toId = findProfileForDrive(drive, { exceptId: activeId });
  let created = false;
  if (!toId) {
    const { kind, companyId } = _profileKindForVault(vault);
    toId = createProfile({ kind, companyId }).id;
    created = true;
  }
  setActiveProfileId(toId);
  console.warn("[unlock] 開いたドライブは選ばれていた記録 (" + activeId + ") とは別のドライブ → 記録 " + toId + (created ? " (新しく作った)" : "") + " に切り替えた");
  _profileSwitchNotice = { fromProfileId: activeId, toProfileId: toId, created, via };
  return _profileSwitchNotice;
}
async function _openedDrive(tagValue, signingKey, vault) {
  let pk = null;
  try { if (signingKey?.publicKeyRaw) pk = await hashPublicKey(signingKey.publicKeyRaw); } catch (_) { pk = null; }
  return { tagValue: tagValue || null, publicKeyHash: pk, driveCreatedAt: (typeof vault?.createdAt === "string" && vault.createdAt) ? vault.createdAt : null };
}

async function openSession({ vault, mek: _rawMekNotAccepted, mekKey, mekHkdfKey, k2Handle, signingKey: signingKeyFromResult,
                             outerKeyBytes, appNameTag, recoveryMaterial,
                             recoverySecret,
                             credIdHash, credentialId, latestTxId, lastEnvelope, restoredFromHistory,
                             currentAppNameTag, currentTierQualifier,
                             // === Phase 7.2-B v2 追加 ===
                             empPrivKey, empPrivHandle, k1Version }) {
  // Stage 2 Phase B: session は MEK を MekKey handle (mekKey / mekHkdfKey) でのみ持つ。 生 MEK を
  //   渡す経路は残っていないはずなので、 来たら黙って保持せず止める (= _session.mek は常に null)。
  if (_rawMekNotAccepted instanceof Uint8Array) {
    _rawMekNotAccepted.fill(0);
    throw new Error("openSession: 生 MEK は受け付けない (MekKey handle 必須)");
  }
  if (!mekKey || typeof mekKey.aes_gcm_encrypt !== "function")
    throw new Error("openSession: mekKey (MekKey handle) 必須 (Rust crypto core)");
  // Phase 7.0: schema v1 -> v2 (records 配列追加) を on-load で migrate。
  vault = migrateVaultSchema(vault);
  // Phase 7.2-B: business mode は signing identity を K2 由来にする (= K1 rotation 不変)。
  // Phase 7.3-A.9 part 3: signingKey が caller から渡されたらそれを使う (= V2 path、 raw K2 不在)
  // Phase 2-H1: Rust SigningKey opaque handle 優先 (= signRequest が duck-type 検出して使用)
  // Stage 2 Phase B: 署名鍵は復号/作成側が MEK・K2 handle から派生した SigningKey handle のみ
  //   (旧 buildSigningState(生 mek) fallback は撤去)。
  if (!(signingKeyFromResult?.handle && typeof signingKeyFromResult.handle.ecdsa_sign === "function"))
    throw new Error("openSession: SigningKey handle 必須 (Rust crypto core)");
  const signingState = {
    signingPrivateKey: signingKeyFromResult.handle,
    signingPublicKey: null,  // not needed in handle path (= verify は server 側)
    publicKeyRaw: signingKeyFromResult.publicKeyRaw,
    publicKeyJwk: signingKeyFromResult.publicKeyJwk,
  };
  const publicKeyHash = await hashPublicKey(signingState.publicKeyRaw);
  // 2026-11-21: 入れ替え済みのドライブを古い組で開いた (見るだけ) ときは、 古い pkHash を meta に書かない
  //   (この端末の次の解錠が、 入れ替え済みの古い口座を見に行かないように)
  // 2026-11-21: ドライブを作った時刻も残す (鍵を入れ替えても変わらない印。 別のドライブの記録に書かないための見分けに使う)
  if (restoredFromHistory?.via !== "replaced") {
    patchMeta({ publicKeyHash, ...((typeof vault?.createdAt === "string" && vault.createdAt) ? { driveCreatedAt: vault.createdAt } : {}) });
  }
  // Phase 7.3-A.8 part 2: rMat / outerKey の CryptoKey 派生を並行保持 (= 段階移行)。
  //   raw bytes は backward compat のため残置、 順次 caller を CryptoKey path に切替予定。
  let _rmatHandle = null;
  let _outerKeyHandle = null;
  try {
    if (recoveryMaterial instanceof Uint8Array && recoveryMaterial.length === 32) {
      // appNameTag 用に RMatKey opaque handle を保持 (CryptoKey HKDF base 廃止)。
      _rmatHandle = await importRMatAsHandle(recoveryMaterial);
      // handle 化: outer 鍵を OuterKey opaque handle で保持 (CryptoKey 不使用)。
      //   rMat→outer の raw bytes は importOuterKeyAsHandle 直後に fill(0)。
      const _obytes = deriveOuterKeyBytes(recoveryMaterial);
      _outerKeyHandle = await importOuterKeyAsHandle(_obytes);
      _obytes.fill(0);
    } else if (outerKeyBytes instanceof Uint8Array && outerKeyBytes.length === 32) {
      // AB unlock: user.id 由来の outerKeyBytes を OuterKey handle に。
      _outerKeyHandle = await importOuterKeyAsHandle(outerKeyBytes);
    }
  } catch (e) {
    console.warn("[openSession] rMatHkdfKey / outerKeyHandle derive failed (non-fatal):", e?.message);
  }

  // Phase 7.3-A.9: raw outerKeyBytes は CryptoKey 派生後 fill(0) で破棄。 session 不在に。
  //   _session.outerKey (= 非 extractable AES-GCM) のみが outer wrap/unwrap source。
  if (_outerKeyHandle && outerKeyBytes instanceof Uint8Array) {
    outerKeyBytes.fill(0);
  }
  // Phase 7.3-A.9: rMatHkdfKey 派生成功時、 raw rMat を fill(0) で破棄。 session 不在に。
  //   addCredentialOnThisDevice 等 raw が必要な操作は factor 再入力で復元する設計。
  if (_rmatHandle && recoveryMaterial instanceof Uint8Array) {
    recoveryMaterial.fill(0);
  }
  // Phase 7.3-A.9 part 2 → Stage 2 Phase B: MEK は handle のみ。 変更系 (changePassword 等) は
  //   _deriveTransientSecretHandle で factors から handle として開き直す。
  _session = {
    vault, mek: null, mekKey,          // mek は互換のため field だけ残す (常に null)
    mekHkdfKey: mekHkdfKey ?? null,  // Phase 7.3-A.7b: sub-key 派生用の HKDF base (MekKey handle)
    rmat: _rmatHandle,               // handle 化: RMatKey opaque handle (appNameTag 派生用)
    outerKeyHandle: _outerKeyHandle, // handle 化: OuterKey opaque handle (outer wrap/unwrap の primary)
    outerKey: null,                  // CryptoKey outer 鍵は廃止 (handle 一本)
    outerKeyBytes: _outerKeyHandle ? null : (outerKeyBytes ?? null),  // handle 不在時のみ raw fallback
    appNameTag,
    k2Handle: k2Handle ?? null,      // 増分1: K2 は MekKey opaque handle のみ (k2AesKey/k2HkdfKey/businessK2 廃止)
    recoveryMaterial: _rmatHandle ? null : (recoveryMaterial ?? null),  // handle 派生成功時は raw 不保持
    recoverySecret: recoverySecret ?? null,
    signingState,
    currentCredIdHash: credIdHash ?? null,
    currentCredentialId: credentialId ?? null,
    latestTxId: latestTxId ?? null,
    lastEnvelope: lastEnvelope ?? null,
    restoredFromHistory: restoredFromHistory ?? null,
    currentAppNameTag: currentAppNameTag ?? null,
    currentTierQualifier: currentTierQualifier ?? null,
    recentlyWrittenTxIds: new Set(),
    recentlyWrittenTxIdsOrder: [],
    // === Phase 7.2-B v2: empPrivKey + k1Version ===
    empPrivKey: empPrivKey ?? null,
    empPrivHandle: empPrivHandle ?? null,  // Phase 2-F8 step 3a: EmpPrivKey opaque handle (dormant)
    k1Version: k1Version ?? null,
    // === Phase 7.2-B v2: admin の K1 を vault から hydrate ===
    k1: null,
  };

  // Phase 7.2-B v2: admin の場合、 vault.k1 (b64u) から session.k1 にロード
  // Phase 7.3-A.7e: _hydrateAdminK1FromVault 廃止。 vault.k1Current は b64u 保管されており、
  //   必要時に _decodeAdminK1FromVault() で transient decode する設計に変更。

  if (!currentAppNameTag && recoveryMaterial) {
    refreshTierQualifier().catch((e) => {
      console.warn("[vault-client] tier refresh failed (non-fatal):", e.message);
    });
  }

  // 2026-11-08: パスキーの user.id の目印を server に登録 (iOS / Android の自動入力が最新を引けるように)。
  _registerUserIdTagOnce();

  // Phase 7.2-B v2.6 hotfix: business mode で emp_pub が server に未登録なら自動再登録 (self-heal)。
  //   症状: signup 時の _registerEmpPubkeyV2 が silent fail (= catch でログのみ) で、
  //         server には corpMember binding はあるが corp:<cid>:member:<pkH> が無い状態。
  //         admin から pending リストにも見えず、 K1 配布もできず、 member は永遠に unlock 不可。
  //   対策: 毎 unlock で envelope.emp_pub があれば再登録 (idempotent、 既存 pubkey なら更新のみ)。
  // Phase 7.3-A.9 part 3 hotfix 3: V2 session では businessK2 が null。
  //   business 判定は lastEnvelope.m === "business" or k2HkdfKey の存在で行う。
  const _isBusinessSession = (lastEnvelope?.m === "business") || !!k2Handle;
  if (_isBusinessSession && lastEnvelope?.emp_pub) {
    _registerEmpPubkeyV2(lastEnvelope.emp_pub, signingState).then(() => {
      console.log("[openSession] emp_pubkey self-heal succeeded");
    }).catch((e) => {
      console.warn("[openSession] emp_pubkey self-heal failed (non-fatal):", e?.message);
    });
  }

  // Phase 7.2-B v2.2: k1Pending envelope なら自動 transition を fire-and-forget で起動
  //   admin が K1 配布済なら fetch-enc-k1 成功 → 実 K1 で再暗号化 → saveVault →
  //   window.dispatchEvent で UI に通知 (= app-main.js が toast 表示)
  if (lastEnvelope?.k1Pending && _isBusinessSession) {
    tryTransitionFromPending().then((r) => {
      if (r?.transitioned && typeof window !== "undefined") {
        try {
          window.dispatchEvent(new CustomEvent("arpass:k1-transitioned", {
            detail: { k1Version: r.k1Version }
          }));
        } catch (e) { /* ignore */ }
      } else if (r?.reason && r.reason !== "not_pending" && typeof window !== "undefined") {
        try {
          window.dispatchEvent(new CustomEvent("arpass:k1-pending-still", {
            detail: { reason: r.reason }
          }));
        } catch (e) { /* ignore */ }
      }
    }).catch((e) => {
      console.warn("[openSession] auto-transition failed:", e?.message);
    });
  }

  // #3: business 非 pending session で body の K1 version が server 現行より古ければ、
  //   現行 K1 mek で body を再暗号化保存して自己治癒する (= K1 rotation 後の社員 vault 移行)。
  //   fire-and-forget。 version が一致していれば tryTransitionK1Version 内で no-op。
  //   restoredFromHistory (= 最新が Arweave 未伝播で history にフォールバックして開いた) 時は
  //   移行を発火させない。 さもないと (a) 毎回の解錠で再保存するチャーン、 (b) forceOverwrite で
  //   伝播中の新版 envelope を上書きする事故、 が起きる。 伝播が追いつけば最新を直接開いて安定。
  if (_isBusinessSession && !lastEnvelope?.k1Pending && !restoredFromHistory) {
    tryTransitionK1Version().then((r) => {
      if (r?.transitioned && typeof window !== "undefined") {
        try {
          window.dispatchEvent(new CustomEvent("arpass:k1-version-upgraded", {
            detail: { fromVersion: r.fromVersion, k1Version: r.k1Version }
          }));
        } catch (e) { /* ignore */ }
      }
    }).catch((e) => {
      console.warn("[openSession] K1 version auto-transition failed (non-fatal):", e?.message);
    });
  }
}


// Phase 7.1-AI: 自分の書込 TX を session に記録 (FIFO bound 100)
function _recordWrittenTxId(txid) {
  if (!_session || !txid) return;
  if (!_session.recentlyWrittenTxIds) {
    _session.recentlyWrittenTxIds = new Set();
    _session.recentlyWrittenTxIdsOrder = [];
  }
  if (_session.recentlyWrittenTxIds.has(txid)) return;
  _session.recentlyWrittenTxIds.add(txid);
  _session.recentlyWrittenTxIdsOrder.push(txid);
  while (_session.recentlyWrittenTxIdsOrder.length > 100) {
    const oldest = _session.recentlyWrittenTxIdsOrder.shift();
    _session.recentlyWrittenTxIds.delete(oldest);
  }
}


// Phase 7.2-B v2.6: server に渡す tier 申告 (= account.vaultSlots を正しく更新するため)。
//   - businessMode (= corp 加入中) なら "corp"
//   - currentTierQualifier === "paid" or "private" なら "paid"
//   - 未確定なら "free" (= 無料層 default、 server も free 扱い)
function _resolveCurrentTier() {
  if (!_session) return "free";
  if (_session.businessMode) return "corp";
  if (_session.currentTierQualifier === "paid") return "paid";
  if (_session.currentTierQualifier === "private") return "paid";
  return "free";
}

/**
 * Phase 6.4.1: Server に現 tier を問い合わせ、currentAppNameTag を更新する。
 * Stripe 購入完了後 / 会社参加・離脱後など、tier が変わるイベントの後に呼ぶ。
 */
export async function refreshTierQualifier() {
  // Phase 7.3-A.9: rMatHkdfKey or recoveryMaterial のどちらかがあれば動く
  if (!_session || (!_session.rmat && !_session.recoveryMaterial)) return null;
  const qualifier = await fetchCurrentTierQualifier();
  // v2.6 hotfix: business mode (= envelope.m === "business") は signup 時に
  //   legacy tag (= deriveAppNameTag(rMat, null)) で write しているので、
  //   /api/balance の race で qualifier が "free" 等になっても currentAppNameTag を
  //   非 legacy 値で上書きしない。 unlock が legacy vlatest を引けず 404 になるバグ防止。
  const isBusinessMode = _session.lastEnvelope?.m === "business" || _session.vault?.mode === "business" || _session.vault?.mode === "admin";
  const useTier = isBusinessMode ? null : qualifier;
  // Phase 7.3-A.8 part 2d: rMatHkdfKey 経由を優先 (= raw rMat 不要)。
  //   fallback で raw rMat (= legacy path)。
  let newTag;
  if (_session.rmat) {
    try {
      const { deriveAppNameTagFromHkdf } = await import("/lib/vault-crypto.js?v=0972c87e");
      newTag = await deriveAppNameTagFromHkdf(_session.rmat, useTier);
    } catch (e) {
      console.warn("[refreshTierQualifier] HKDF path failed, falling back to raw:", e?.message);
      newTag = deriveAppNameTag(_session.recoveryMaterial, useTier);
    }
  } else {
    newTag = deriveAppNameTag(_session.recoveryMaterial, useTier);
  }
  _session.currentTierQualifier = qualifier;  // 表示・billing 用に元の値は保持
  _session.currentAppNameTag = newTag;
  // Persist to localStorage so other tabs / next page-load can pick it up.
  // Phase 7.0w-AR: tag は {name,value} オブジェクト
  patchMeta({ currentAppNameTag: newTag, currentTierQualifier: qualifier });
  return { qualifier, appNameTag: newTag };
}

// ---------------------------------------------------------------------------
// WebAuthn ヘルパー (Passkey + PRF)
// ---------------------------------------------------------------------------

const RP_ID = (typeof location !== "undefined") ? location.hostname : "arpass.io";
const PRF_SALT = new TextEncoder().encode("arpass-passkey-prf-salt-v1");

// 2026-11-14: パスキーの画面から返事が来ないときは打ち切る。 Android (moto g66j) で、 OS のパスキー選択画面
//   (com.android.credentialmanager) が開く途中で落ち (DeadObjectException を 2 回出して OS があきらめた)、
//   Chrome の navigator.credentials.get が返事の無いまま止まった (timeout: 60000 も効かない)。 待っている
//   間はロック解除のボタンが押せず、 ドライブを切り替えても戻らなかった。 WebAuthn の timeout (60 秒) より
//   少し長く待ってから打ち切る。 打ち切っても Chrome の中に前の求めが残ることがあり、 そのときは次の
//   get / create が「A request is already pending」で断られる。 どちらも同じ code にして、 画面の
//   読み込み直しを案内する (app-main の _showPasskeyNoResponse)。
//   WebAuthn に渡すものは今までと同じ (signal も足さない。 iPhone の Safari は渡すオブジェクトの形で
//   NFC の 2 回目が落ちたことがある)。 呼ぶのも今までどおり同期で (ユーザー操作の続きとして) 呼ぶ。
//   打ち切りはページの側で待つのをやめるだけ。
const WEBAUTHN_DEADLINE_MS = 90 * 1000;
function _passkeyNoResponseError(cause) {
  const e = new Error("Passkey の画面から返事がありませんでした");
  e.name = "NotAllowedError";   // 呼び出し側の「キャンセル / タイムアウト」の扱いにそろえる
  e.code = "passkey_no_response";
  if (cause) e.original = cause;
  return e;
}
async function _webauthnWithDeadline(kind, options) {
  let timer = null;
  const call = navigator.credentials[kind](options);
  Promise.resolve(call).catch(() => {});   // 打ち切ったあとで届いた失敗は捨てる
  const deadline = new Promise((_, reject) => {
    timer = setTimeout(() => reject(_passkeyNoResponseError()), WEBAUTHN_DEADLINE_MS);
  });
  try {
    return await Promise.race([call, deadline]);
  } catch (e) {
    if (e?.code !== "passkey_no_response" && /request is already pending/i.test(String(e?.message || ""))) {
      throw _passkeyNoResponseError(e);
    }
    throw e;
  } finally {
    clearTimeout(timer);
  }
}

export async function createPasskey(userId, displayName, opts = {}) {
  const userIdBytes = userId instanceof Uint8Array
    ? userId
    : new TextEncoder().encode(userId);
  // iOS 殻 + security key(hwkey) 登録は native へ (WKWebView は security key の create 不可)。
  if (opts.securityKey && _hasNativeHwkey()) {
    console.log("[createPasskey] iOS native registration 経路");
    const _nat = await nativeHwkeyRegister(userIdBytes, displayName);
    // native は authenticatorData を返さないので、 保管場所はセキュリティキーと登録した環境だけ
    return { ..._nat, store: { attachment: "cross-platform", ...registrationEnv() } };
  }
  if (!navigator.credentials?.create) throw new Error("WebAuthn unavailable");
  const challenge = crypto.getRandomValues(new Uint8Array(32));
  // Phase 7.5X revert: 7.5U で create() UV を "preferred" に split したが、
  //   PIN 設定済 YubiKey で hmac-secret PRF が UV 状態に依存する仕様のため、
  //   create-time UV=true → 後の get() UV=discouraged で PRF mismatch を
  //   起こす可能性 (= user 報告 「Android で作った vault が Android では
  //   読めない」 の原因と推定)。 UV=discouraged 一貫に戻す。
  let cred;
  try {
    cred = await _webauthnWithDeadline("create", {
      publicKey: {
        challenge,
        rp: { id: RP_ID, name: "Arpass" },
        user: { id: userIdBytes, name: displayName, displayName },
        pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }], // ES256 + RS256 (browser warning 回避)
        authenticatorSelection: {
          userVerification: opts.userVerification || "preferred",
          // envelope v7: discoverable (resident) credential なら新端末で userHandle が
          //   返り、v7 user.id を読める。v7 personal vault は requireResidentKey:true。
          residentKey: opts.requireResidentKey ? "required" : "preferred",
          // YubiKey モード: セキュリティキーに限る。 指定しないと Android は Google パスワード
          //   マネージャーを既定の保存先に出し、 指紋 1 回でスマホ側に鍵ができてしまう (2026-11-01)。
          ...(opts.securityKey ? { authenticatorAttachment: "cross-platform" } : {}),
        },
        extensions: { prf: { eval: { first: PRF_SALT } } },
        timeout: 60000,
      },
    });
  } catch (e) {
    // Phase 7.5U: 詳細エラー診断。 「Unknown error」 系は YubiKey 容量フルが多い。
    console.error("[createPasskey] navigator.credentials.create() failed:",
      e?.name, e?.message);
    const msg = String(e?.message || "");
    if (/KEY_STORE_FULL|key store|storage[\s_]?full|insufficient[\s_]?storage/i.test(msg)) {
      const er = new Error("YubiKey の discoverable credential 容量がいっぱいです。ykman で不要な credential を削除してから再試行してください。");
      er.code = "yubikey_storage_full";
      er.original = e;
      throw er;
    }
    if (/unknown error|credential[\s_]?manager/i.test(msg)) {
      const er = new Error("YubiKey 作成に失敗 (Unknown error)。YubiKey 容量がいっぱい / PIN モード不一致 / authenticator が拒否 のいずれかが原因の可能性があります。 ykman で discoverable credential を確認してください。");
      er.code = "passkey_create_unknown";
      er.original = e;
      throw er;
    }
    throw e;
  }
  if (!cred) throw new Error("Passkey creation cancelled");
  // YubiKey モードで、 スマホ内 / Google パスワード マネージャー / 別の端末 (hybrid) に鍵が
  //   できた場合は使わずに止める。 判定材料が無い (null / 空) ときは通す。
  if (opts.securityKey) {
    const _att = cred.authenticatorAttachment || null;
    const _tr = typeof cred.response?.getTransports === "function" ? cred.response.getTransports() : [];
    console.log("[createPasskey] securityKey attachment=" + _att + " transports=" + JSON.stringify(_tr));
    if (_att === "platform" || _tr.includes("internal") || _tr.includes("hybrid")) {
      const er = new Error("YubiKey 以外 (スマホや Google パスワード マネージャーなど) に鍵が作られたため、登録を中止しました。");
      er.code = "hwkey_not_security_key";
      // 2026-11-21: できてしまった鍵はドライブでは使わないので、 パスワードマネージャーに消すよう伝える
      throw await _signalOrphanPasskey(er, cred.rawId ? new Uint8Array(cred.rawId) : null);
    }
  }
  const credentialId = new Uint8Array(cred.rawId);
  // 保管場所 (AAGUID・attachment・transports・登録した環境) を登録端末の一覧用に控える。 読めなくても登録は続ける。
  let store = null;
  try { store = passkeyStoreInfo(cred, registrationEnv()); } catch (_) { store = null; }
  const ext = cred.getClientExtensionResults?.();
  let prfOutput = ext?.prf?.results?.first ? new Uint8Array(ext.prf.results.first) : null;
  // 素早い解錠 (作成直後の提案): 作成のときの UV フラグ (authenticatorData の flags の bit 2)。
  let uv = false;
  try {
    const ad = typeof cred.response?.getAuthenticatorData === "function" ? new Uint8Array(cred.response.getAuthenticatorData()) : null;
    uv = !!(ad && ad.length >= 33 && (ad[32] & 0x04));
  } catch (_) { uv = false; }
  // 多くのセキュリティキー (YubiKey 等) は create 時に PRF 出力を返さず prf.enabled のみ
  //   返す。 その場合は作成直後に get() を 1 回行い PRF 出力を取得する。 platform
  //   authenticator は通常 create 時に PRF を返すためこの追加 get は走らない (追加タッチ無し)。
  // hwkey (userVerification=discouraged) は、 create() が PRF を返しても
    //   それは create ceremony (UV あり) の PRF。 解錠は UV なしの PRF を使うため、
    //   create() の PRF は捨て、 必ず follow-up get (discouraged) の PRF を採る。
    if (!prfOutput || opts.userVerification === "discouraged") {
    console.log("[createPasskey] follow-up get() で PRF 取得 (セキュリティキー経路)");
    // 2026-11-17: 2 回目の直前に画面へ案内を出す (ふつうの経路も。 前は YubiKey の経路だけだった)。
    //   get はこのあと同期のまま呼ぶ (ユーザー操作の続きのうちに)。
    if (typeof opts.onFollowup === "function") opts.onFollowup();
    // create() が返した PRF (hwkey では使わない) は、 ここで消す (追加の get が失敗しても残さない)
    _wipePrf(prfOutput);
    prfOutput = null;
    let got;
    try {
      got = await authenticateWithPasskey(credentialId, {
        ...(opts.followupTransports ? { transports: opts.followupTransports } : {}),
        ...(opts.userVerification ? { userVerification: opts.userVerification } : {}),
      });
      try { _assertSameCredential(credentialId, got?.credentialId); } catch (e) { _wipePrf(got?.prfOutput); throw e; }
    } catch (e) {
      _followupDone(opts, false);
      // パスキーは保管場所にもうできているが、 ドライブにはまだ入っていない。 呼び出し側が
      //   「保管場所から消して、 やり直してください」と出せるよう、 ふつうの経路では code を付けて投げ直す
      //   (YubiKey の経路は今までどおりの code で、 画面の文も今までどおり。 2 回目でも PRF が返らない端末は
      //   prf_unsupported のまま投げ、 OS の更新の案内を出す)。
      // 2026-11-21: ふつうの経路では、 できたパスキーはドライブでは使わないので、 パスワードマネージャーに消すよう伝える
      //   (YubiKey の中の鍵には効かないので、 YubiKey の経路では伝えない)
      if (opts.securityKey) throw e;
      throw await _signalOrphanPasskey(e?.code === "prf_unsupported" ? e : _followupFailedError(e), credentialId);
    }
    _followupDone(opts, true);
    prfOutput = got?.prfOutput || null;
    uv = !!got?.uv;
  }
  if (!prfOutput) {
    const er = _prfUnsupportedError("PRF extension required but not returned by authenticator");
    throw opts.securityKey ? er : await _signalOrphanPasskey(er, credentialId);
  }
  return { credentialId, prfOutput, uv, store };
}

// 2 回目の認証 (PRF を受け取る get) が終わった知らせ。 画面の案内を消すため。 呼び出し側の失敗で登録は止めない。
function _followupDone(opts, ok) {
  if (typeof opts?.onFollowupDone !== "function") return;
  try { opts.onFollowupDone(ok); } catch (_) {}
}

// 2 回目の認証が取り消し・失敗で終わった (2026-11-17)。 パスキーは保管場所にできたが、 ドライブには足していない。
//   causeCode: passkey_wrong_credential (別のパスキーが選ばれた) / passkey_no_response (返事が無かった) / NotAllowedError など。
function _followupFailedError(cause) {
  const er = new Error("パスキーは保管場所にできましたが、 2 回目の認証が終わらなかったため、 ドライブには足していません。 保管場所から消して、 やり直してください。");
  er.code = "passkey_followup_failed";
  er.causeCode = cause?.code || cause?.name || null;
  er.original = cause;
  return er;
}

// 呼び出し側 (画面) から渡された、 2 回目の認証の前後の知らせを createPasskey に渡す。
function _followupOpts(opts) {
  return {
    ...(typeof opts?.onFollowup === "function" ? { onFollowup: opts.onFollowup } : {}),
    ...(typeof opts?.onFollowupDone === "function" ? { onFollowupDone: opts.onFollowupDone } : {}),
  };
}

// YubiKey モードの鍵の名前。 YubiKey の中では鍵がドライブ単位に並ばず、 Android は
//   タッチ後にこの名前の一覧を出すため、 同じドライブの鍵には同じ「ドライブ作成日時」と
//   通し番号を付けて見分けられるようにする (2026-11-01)。
function _hwkeyKeyName(driveCreatedAt, index) {
  const d = driveCreatedAt instanceof Date && !isNaN(driveCreatedAt) ? driveCreatedAt : new Date();
  const p = (n) => String(n).padStart(2, "0");
  return `Arpass YubiKey ${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ` +
    `${p(d.getHours())}:${p(d.getMinutes())} #${index}`;
}

// 名指しした追加 get() で返ってきた資格情報が、名指しした鍵と同じか確かめる。
//   Android はこの get() でもパスキー一覧を出すため、 別の鍵の PRF で keyslot を
//   作ってしまわないよう、 違えば止める (2026-11-01)。
function _assertSameCredential(expected, got) {
  const same = expected instanceof Uint8Array && got instanceof Uint8Array &&
    expected.length === got.length && expected.every((v, i) => v === got[i]);
  if (!same) {
    const e = new Error("2 回目の確認に使われた鍵が、最初にタッチした鍵と違いました。もう一度、同じ鍵で確認してください。");
    e.code = "passkey_wrong_credential";
    throw e;
  }
}

// パスキーの PRF の値 (32 byte) を、 使い終わったら 0 で消す (2026-11-13、 八巻さん「はい、直して」)。
//   new Uint8Array(ext.prf.results.first) は認証器の ArrayBuffer をそのまま見ているので、 元の buffer も消える。
//   Uint8Array でないもの (null など) は何もしない。 素早い解錠の登録待ち (_quMaybeHold) は自分の写しを持つ。
function _wipePrf(...xs) { for (const x of xs) if (x instanceof Uint8Array) x.fill(0); }

// PRF 未対応端末 (iOS/iPadOS < 18.4 等) で投げる共通エラー。 code で UI が
//   「iOS/iPadOS 18.4 以降が必要」の分かりやすい案内に差し替えられるようにする。
function _prfUnsupportedError(msg) {
  const e = new Error(msg || "PRF extension required but not returned");
  e.code = "prf_unsupported";
  return e;
}

export async function authenticateWithPasskey(credentialIdHint = null, options = {}) {
  // Phase 5.3-J: 「hint 経路 + picker fallback」のハイブリッド。
  //
  //   - credentialIdHint がある & options.forcePicker !== true:
  //       allowCredentials = [{ id: hint }] で auto-fill 期待 (1 クリック)
  //       → ただし hint Passkey が消えてる / ユーザーがキャンセルした場合は
  //         呼び出し側が自動 retry (forcePicker:true) する
  //   - credentialIdHint なし、または forcePicker:true:
  //       allowCredentials = [] で全候補ピッカーを表示
  //
  // これで:
  //   - 通常: 1 クリック (hint で前回 Passkey が auto-select)
  //   - 別 Passkey に切替: 呼び出し側が forcePicker:true で再呼出 → picker
  //   - hint Passkey 消失: 呼び出し側が catch して forcePicker:true で再呼出
  if (!navigator.credentials?.get) throw new Error("WebAuthn unavailable");
  const challenge = crypto.getRandomValues(new Uint8Array(32));
  const usePicker = options.forcePicker || !credentialIdHint;
  const allowCredentials = usePicker
    ? []
    : [{
        type: "public-key",
        id: credentialIdHint,
        // transports を渡すとブラウザが対象 authenticator (YubiKey) へ直行しやすい
        //   (= specific get が picker 化されるのを防ぐ)。
        ...(Array.isArray(options.transports) && options.transports.length
          ? { transports: options.transports } : {}),
      }];
  console.log("[authenticateWithPasskey] usePicker=" + usePicker +
    " allowCredentials=" + allowCredentials.length +
    (options.forcePicker ? " (forcePicker)" : ""));
  // Phase 7.5Y refactored (Phase 7.5Z hotfix):
  //   skipPrfExtension support を 7.5Y で追加したが、 extensions を object literal の
  //   外で代入する形に変えたところ iPhone Safari NFC の 2 nd tap が落ちた user 報告。
  //   iOS Safari の publicKey object 取扱いに property ordering 依存があるのか、
  //   原因は不明だが、 元の literal placement に戻す。 spread で skipPrfExtension
  //   時のみ extensions を省く形にし、 通常時のオブジェクト構造は 7.5Y 以前と
  //   bit-identical にする。
  const _prfExt = options.skipPrfExtension ? {} : {
    extensions: {
      // PRF 拡張: specific get (allowCredentials 名指し) では spec 準拠の
      //   evalByCredential を使う。 eval のままだと一部ブラウザ (Mac Safari) が
      //   specific get を拒否する。 discoverable get は eval を使う。
      prf: (!usePicker && credentialIdHint)
        ? { evalByCredential: { [b64uEncode(credentialIdHint)]: { first: PRF_SALT } } }
        : { eval: { first: PRF_SALT } },
    },
  };
  const _getPk = {
    challenge,
    rpId: RP_ID,
    allowCredentials,
    // hwkey は PRF が UV 有無で変わるため "required" を渡す (= UV 必須)。
    userVerification: options.userVerification || "preferred",
    ..._prfExt,
    timeout: 60000,
  };
  // WebAuthn L3 hints: 呼び出し側が options.hints=["security-key"] を渡すと、
  //   ブラウザ UI を YubiKey 直行にできる (= 同期パスキー一覧のノイズを減らす)。
  //   未対応ブラウザは hints を無視するだけなので安全。
  if (Array.isArray(options.hints) && options.hints.length) _getPk.hints = options.hints;
  const cred = await _webauthnWithDeadline("get", { publicKey: _getPk });
  if (!cred) throw new Error("Passkey auth cancelled");
  const ext = cred.getClientExtensionResults?.();
  const prfOutput = ext?.prf?.results?.first ? new Uint8Array(ext.prf.results.first) : null;
  // prfOptional: picker get では PRF が返らないことがあるため、 呼び出し側が
  //   2 段 get を行えるよう「PRF 無しでも返す」モードを許可する。
  if (!prfOutput && !options.prfOptional) throw _prfUnsupportedError("PRF extension required but not returned");
  // envelope v7: discoverable credential なら userHandle (= WebAuthn user.id) が返る。
  //   新端末で v7 user.id から outer 鍵 / appNameTag を取り出すために使う (旧 caller は無視)。
  const _uh = cred.response?.userHandle;
  const userHandle = _uh ? new Uint8Array(_uh) : null;
  // 2026-11-09 素早い解錠 (設計書 §3.3 の 1): authenticatorData の UV フラグ (flags の bit 2)。
  //   UV の無い認証器 (PIN の無い USB キーなど) では素早い解錠を登録しない。
  let uv = false;
  try {
    const ad = cred.response?.authenticatorData ? new Uint8Array(cred.response.authenticatorData) : null;
    uv = !!(ad && ad.length >= 33 && (ad[32] & 0x04));
  } catch (_) { uv = false; }
  return { credentialId: new Uint8Array(cred.rawId), prfOutput, userHandle, uv };
}

// ---------------------------------------------------------------------------
// createVault — 新規アカウント
// ---------------------------------------------------------------------------

/**
 * Secret Scanning: Recovery 文字列の照合 index (ss:rs:<hash> -> pkHash) を server に登録。
 *   漏洩検出 webhook がユーザを特定するため。 server は hash しか受け取らない (ZK 維持)。
 *   非致命: 失敗しても vault 作成/再発行は続行する。
 */
// 2026-11-08: パスキーの user.id に入る保存場所の目印 (_session.appNameTag = 作成時の tier 無しタグ) を、
//   この account の vault の目印として server に登録する (POST /api/vault/userid-tag)。
//   iOS / Android の自動入力は user.id の目印で /api/vault/latest?app= を引く。 2 回目以降の保存は
//   tier つきのタグに書かれるので、 登録が無いと作成直後の古い vault を開いていた。
//   端末ごとに 1 回だけ (meta.userIdTagRegistered に覚える)。 失敗しても解錠は止めない。
function _registerUserIdTagOnce() {
  try {
    const tagValue = _session?.appNameTag?.value;
    const signingState = _session?.signingState;
    if (!tagValue || !signingState) return;
    if (readMeta()?.userIdTagRegistered === tagValue) return;
    registerVaultUserIdTag(tagValue, signingState).then((r) => {
      if (r.ok) {
        if (_session?.appNameTag?.value === tagValue) patchMeta({ userIdTagRegistered: tagValue });
      } else {
        console.warn("[userid-tag] register skipped:", r.code || "unknown");
      }
    }).catch((e) => console.warn("[userid-tag] register failed (non-fatal):", e?.message));
  } catch (e) {
    console.warn("[userid-tag] register failed (non-fatal):", e?.message);
  }
}

async function _registerRecoveryHash(newRecovery, oldRecovery, signingState) {
  try {
    if (!newRecovery || !signingState) return;
    const rsHash = await recoveryStringToHashHex(newRecovery);
    const body = { rsHash };
    if (oldRecovery) {
      try { body.oldRsHash = await recoveryStringToHashHex(oldRecovery); } catch (_) {}
    }
    await signedFetch("/api/secret-scanning/register", "POST", body, signingState);
  } catch (e) {
    console.warn("[secret-scanning] recovery hash register failed (non-fatal):", e?.message);
  }
}

// ---------------------------------------------------------------------------
// 2026-11-20: Recovery の漏れの知らせ (GitHub Secret Scanning)。 解錠のあと、 画面が 1 回だけ取りに行く。
//   失敗しても解錠は止めない (null)。 「あとで」はこのセッションの間だけ隠す (サーバーには書かない)。
//   消えるのは Recovery を完全に作り直したとき (Case B) だけ: pkHash が新しくなり、 新しいアカウントには知らせが無い。
//   Case A (MEK を変えない) では消えない (漏れた Recovery と今のマスターで、 今と同じ MEK が取れるため。
//   docs/crypto-2of3.md 8.3 節)。
// ---------------------------------------------------------------------------
/**
 * @returns {Promise<{kind:string, detectedAt:string|null, source:string|null, url:string|null}|null>}
 */
export async function recoveryLeakNoticeForSession({ timeoutMs = 6000 } = {}) {
  const s = _session;
  if (!s?.signingState) return null;
  if (s.leakNoticeDismissed) return null;
  if (s.leakNotice !== undefined) return s.leakNotice;
  if (!s.leakNoticePromise) {
    s.leakNoticePromise = (async () => {
      try {
        const res = await signedFetch("/api/secret-scanning/notice", "GET", null, s.signingState, { timeoutMs });
        if (!res.ok) return undefined;   // 取れなかった: 次に画面を出したときにもう一度
        const j = await res.json().catch(() => null);
        const n = j?.notice;
        return n && n.kind === "recovery_secret_leak" ? n : null;
      } catch (e) {
        console.warn("[secret-scanning] notice fetch failed (non-fatal):", e?.message || e);
        return undefined;
      }
    })().then((n) => {
      s.leakNoticePromise = null;
      if (n !== undefined) s.leakNotice = n;
      return (s.leakNoticeDismissed ? null : (n ?? null));
    });
  }
  return s.leakNoticePromise;
}
/** 「あとで」: このセッションの間だけ出さない。 */
export function dismissRecoveryLeakNoticeForSession() {
  if (_session) _session.leakNoticeDismissed = true;
}
/** このセッションで分かっている漏れの知らせ (「あとで」で隠していても返す)。 Case A を止めるのに使う。 */
export function knownRecoveryLeakNotice() {
  return _session?.leakNotice ?? null;
}

// ── iOS 本番アプリ (WKWebView) 連携: autofill 拡張への provisioning ───────────
//   iOS 殻 (window.webkit.messageHandlers.arpassAutofill) でのみ発火。他環境は no-op。
//   iOS の autofill 拡張は自前で WebAuthn assertion 不可 → 本体で得た PRF/userHandle を
//   App Group secret.bin に、entries(domain/user/recordId) を ASCredentialIdentityStore に渡す。
function _iosAutofillMH() {
  try { return globalThis.webkit?.messageHandlers?.arpassAutofill ?? null; } catch { return null; }
}
function _iosHostFrom(sv) {
  if (!sv) return "";
  try { return new URL(sv.includes("://") ? sv : "https://" + sv).host || ""; } catch { return ""; }
}
// 解錠 secret (PRF 32B / userHandle 57B / credIdHash) を native (secret.bin) へ。
function provisionIosAutofill({ prfOutput, userHandle, credIdHash }) {
  const mh = _iosAutofillMH();
  if (!mh) return;
  try {
    if (!prfOutput || !userHandle || !credIdHash) return;
    // 2026-11-07: ネイティブ (AutofillBridge / Rust decode_user_id_v7) は 57 byte の v7 しか受け付けない。
    //   v8 (61 byte、2026-07-17 以降のパスキー) は v7 の並びにそろえて渡す (userIdForNativeAutofill 参照)。
    //   以前は 57 byte 以外を捨てていたため、v8 のパスキーでは自動入力が使えなかった。
    const uh57 = userIdForNativeAutofill(userHandle instanceof Uint8Array ? userHandle : new Uint8Array(userHandle));
    if (prfOutput.length !== 32 || !uh57) {
      console.warn("[ios-autofill] skip store: 長さ不正 prf=" + prfOutput.length + " uh=" + userHandle.length);
      return;
    }
    mh.postMessage({ action: "store", prf: b64uEncode(prfOutput), userHandle: b64uEncode(uh57), credIdHash });
    console.log("[ios-autofill] secret store 送信");
  } catch (e) { console.warn("[ios-autofill] store 失敗(non-fatal):", e?.message); }
}
// vault.entries を identity store に登録 (domain/user/recordId のみ。パスワードは渡さない)。
function registerIosAutofillIdentities(vault) {
  const mh = _iosAutofillMH();
  if (!mh) return;
  try {
    const list = Array.isArray(vault?.entries) ? vault.entries : [];
    const entries = [];
    for (const e of list) {
      if (!e || !e.id) continue;
      const domain = _iosHostFrom(e.url || e.site || "");
      if (!domain) continue;
      entries.push({ domain, user: e.user || "", recordId: e.id });
    }
    mh.postMessage({ action: "registerIdentities", entries });
    console.log("[ios-autofill] identities 送信 " + entries.length + " 件");
  } catch (e) { console.warn("[ios-autofill] identities 失敗(non-fatal):", e?.message); }
}
// hwkey(Master 無し)の解錠 secret(PRF/userHandle25B/credIdHash)を native Keychain(Face ID)へ。
function provisionIosAutofillHwkey({ prfOutput, userHandle, credIdHash }) {
  const mh = _iosAutofillMH();
  if (!mh) return;
  try {
    if (!prfOutput || !userHandle || !credIdHash) return;
    if (prfOutput.length !== 32) { console.warn("[ios-autofill] hwkey skip: prf 長さ不正 " + prfOutput.length); return; }
    mh.postMessage({ action: "storeHwkey", prf: b64uEncode(prfOutput), userHandle: b64uEncode(userHandle), credIdHash });
    console.log("[ios-autofill] hwkey secret store 送信 (Keychain)");
  } catch (e) { console.warn("[ios-autofill] hwkey store 失敗(non-fatal):", e?.message); }
}

// Android TWA autofill: 解錠した Vault の credId + userHandle を native の「直行キャッシュ」へ
//   上書き provision する。hwkey / AB を区別せず「最後に TWA 内で解錠した Vault」を autofill が
//   使うための統一経路。autofill 側は userHandle の長さ(25B=hwkey / 57B=AB)でモードを自動判別。
//   credId / userHandle は秘密ではない。TWA(standalone/fullscreen)のときだけ実行し、
//   desktop ブラウザ等では no-op。受け口は arpass-provision://cred?credId=..&uh=.. (iframe)。
// Android TWA: 最後の解錠で作った provision URL。明示的な「📲 自動入力に登録」ボタンから
//   user gesture で発火するために保持する (custom scheme 起動には activation が必須)。
let _androidProvisionUrl = null;
export function hasAndroidProvision() { return !!_androidProvisionUrl; }
// 2026-11-08: 自動入力の初期設定カードが「どの Vault をこの端末に登録したか」を覚えるための短い識別子。
//   credId / userHandle は秘密ではないが、localStorage にはそのまま置かず 32bit FNV-1a の 16 進にする。
export function androidProvisionKey() {
  if (!_androidProvisionUrl) return null;
  let h = 0x811c9dc5;
  for (let i = 0; i < _androidProvisionUrl.length; i++) {
    h ^= _androidProvisionUrl.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h.toString(16).padStart(8, "0");
}
// provision 起動は Android 標準の intent:// (package 明示) + top-level navigation で行う。
//   custom scheme(arpass-provision://)の iframe 起動は TWA Chrome では弾かれ Activity が起動しない
//   (実機確認 2026-06-29: ボタンの user gesture でも provisioned cred 出ず)。intent:// は Chrome が
//   特別扱いして package=io.arpass.twa の Activity を確実に起動する。外部 intent 遷移はページを
//   置換しないので TWA はそのまま留まる。
export function fireAndroidProvision() {
  if (!_androidProvisionUrl) return false;
  try {
    window.location.href = _androidProvisionUrl;
    console.log("[android-autofill] provision 手動発火(button, intent://)");
    return true;
  } catch (e) { console.warn("[android-autofill] manual provision 失敗:", e?.message); return false; }
}
function provisionAndroidAutofill({ credentialId, userHandle }) {
  try {
    if (!credentialId || !userHandle) return;
    // Android TWA 限定。iOS は別系統(provisionIosAutofill=webkit messageHandler→App Group)で
    //   provision するため、ここを iOS の WKWebView / ホーム追加 PWA で動かしてはいけない
    //   (arpass-provision:// は Android intent 専用 → iOS では壊れたボタンになる)。UA で Android に限定。
    const isAndroid = typeof navigator !== "undefined" && /Android/i.test(navigator.userAgent || "");
    const mm = typeof window !== "undefined" && window.matchMedia;
    const inApp = mm && (mm("(display-mode: standalone)").matches || mm("(display-mode: fullscreen)").matches);
    if (!isAndroid || !inApp) return;
    const cid = credentialId instanceof Uint8Array ? credentialId : new Uint8Array(credentialId);
    const uhRaw = userHandle instanceof Uint8Array ? userHandle : new Uint8Array(userHandle);
    // 2026-11-07: Android の AutofillAuthActivity は user.id を 57 byte (v7) / 25 byte (hwkey) でしか受け付けない。
    //   v8 (61 byte) は v7 の並びにそろえる (userIdForNativeAutofill)。hwkey の 25 byte はそのまま渡す。
    const uh = userIdForNativeAutofill(uhRaw) ?? uhRaw;
    // intent:// 形式 (Chrome が package 明示で Activity を起動)。data = arpass-provision://cred?...
    const q = "cred?credId=" + encodeURIComponent(b64uEncode(cid))
            + "&uh=" + encodeURIComponent(b64uEncode(uh));
    // staging.arpass.io だけ Android の staging のビルドを名指し (android-autofill-setup.js の androidAppPackage と同じ)
    const pkg = (typeof location !== "undefined" && location.hostname === "staging.arpass.io") ? "io.arpass.twa.staging" : "io.arpass.twa";
    const intentUrl = "intent://" + q + "#Intent;scheme=arpass-provision;package=" + pkg + ";end";
    _androidProvisionUrl = intentUrl;  // 「📲 自動入力に登録」ボタン(明示タップ)で発火する
    console.log("[android-autofill] provision URL 準備完了(ボタンで発火) uhLen=" + uh.length);
  } catch (e) { console.warn("[android-autofill] provision 失敗(non-fatal):", e?.message); }
}

// 2026-11-13: この端末のパスキーを作り直したとき (マスターの変更、 Recovery の再発行のあとの作り直し、
//   端末の追加)、 自動入力 (iPhone / Android) に新しいパスキーの値を渡す。 解錠のときと同じ値。
//   渡さないと、 自動入力はアプリをマスターで開き直すまで古いパスキーの値を使い続ける。 マスターの変更では
//   古いパスキーの包みが消えるので、 新しいマスターでも古いマスターでも開けなかった (iPhone の確認で気づいた)。
//   書き込みが済んでから呼ぶ (サーバの最新の版に新しいパスキーの包みがあるときだけ)。
//   iPhone: ネイティブが Keychain に置き直す。 素早い解錠の登録は古いパスキーのものなので、 自動入力は
//     Master 入力に切り替わる (次にアプリをマスターで開くと、 素早い解錠を作り直す)。
//   Android: 「📲 自動入力に登録」のタップで渡す値を新しくする (自動入力の初期設定カードが未登録に戻る)。
function _provisionAutofillForNewPasskey({ prfOutput, userHandle, credIdHash, credentialId }) {
  provisionIosAutofill({ prfOutput, userHandle, credIdHash });
  provisionAndroidAutofill({ credentialId, userHandle });
}

// ============================================================================
// 素早い解錠 (quick unlock) — 登録・一覧・取り消し・epoch (設計書 §3.3〜3.7、 段階 2)
// ----------------------------------------------------------------------------
// kind = "native" (iPhone アプリ): blob と PRF はネイティブの Keychain (.biometryCurrentSet)。 自動入力の拡張と
//   アプリ本体 (段階 3、 readQuick) が Face ID → サーバの答え → blob を開く → 最新の版を開く。
// kind = "browser" (PC のブラウザ、 Android の TWA など、 段階 3): blob は quick-unlock.js の保存先 (localStorage の別キー) だけ。
//   期限 90 日。 マスターで開くたびに古い登録を外して登録し直す (設計書 §3.5)。
// 個人モードとビジネスの社員 (段階 3、 会社が許すとき)。 会社の管理者のドライブと YubiKey モードは対象外。
//
// 値の扱い:
//   - pMat と userIdKek は、 マスターで最新の版を AB で開けたときだけ、 登録が終わるまで持つ (_quPending)。
//     10 分で消す。 ロックでも消す。 登録・辞退・失敗のどれでもすぐ消す。
//   - y は登録の応答で受け取り、 blob を封じたらすぐ消す。 Kwrap と skQ は Rust の中だけ。
// ============================================================================

const QU_PENDING_TTL_MS = 10 * 60 * 1000;
let _quCreateHold = null;   // createVault の直後に値を作っている途中なら、 その Promise
const QU_NATIVE_STORE_TIMEOUT_MS = 8000;
let _quPending = null;
let _quPendingTimer = null;

function _wipeQuPending() {
  if (_quPendingTimer) { clearTimeout(_quPendingTimer); _quPendingTimer = null; }
  const p = _quPending;
  _quPending = null;
  if (!p) return;
  for (const k of ["pMat", "userIdKek", "prfOutput"]) {
    if (p[k] instanceof Uint8Array) p[k].fill(0);
  }
}

/** iPhone アプリが素早い解錠 (storeQuick) を扱えるか。 古いアプリ (1.0.9 まで) は印を付けないので false。 */
export function quickUnlockNativeSupported() {
  try {
    return !!_iosAutofillMH() && Number(globalThis.__arpassNativeQuickUnlock || 0) >= 1;
  } catch { return false; }
}
/** iPhone アプリ本体で、 Keychain の値を Face ID で読み出せるか (readQuick、 段階 3 のアプリ)。 */
export function quickUnlockNativeReadSupported() {
  try {
    return !!_iosAutofillMH() && Number(globalThis.__arpassNativeQuickUnlock || 0) >= 2;
  } catch { return false; }
}

// この環境で登録する種類。 iPhone アプリなら native (古いアプリは対象外 = null)、 それ以外はブラウザ。
function _quKindHere() {
  if (_iosAutofillMH()) return quickUnlockNativeSupported() ? "native" : null;
  if (typeof navigator === "undefined" || !navigator.credentials?.get) return null;
  return "browser";
}

function _quModeOk() {
  // 個人モードと、 ビジネスの社員 (段階 3)。 管理者 (admin) のドライブは社員の encryptedRecovery を預かるので対象外。
  //   YubiKey モード (m: "hwkey") もマスターが無いので対象外。
  const env = _session?.lastEnvelope;
  if (!_session || !env) return false;
  const mode = currentVaultMode();
  if (mode === "personal") return !env.m;
  if (mode === "business") return env.m === "business";
  return false;
}
function _quIsBusiness() { return _session?.lastEnvelope?.m === "business"; }

// unlockWithPasswordAndPasskey から呼ぶ。 持つなら true (呼び出し側は消さない)。
function _quMaybeHold({ pMat, userIdKek, prfOutput, credentialId, credIdHash, userHandle, uv, envelope, path, restored }) {
  _wipeQuPending();
  try {
    const kind = _quKindHere();
    if (!kind) return false;
    if (!(pMat instanceof Uint8Array) || !(userIdKek instanceof Uint8Array)) return false;
    if (restored || path !== "AB" || !uv) return false;
    if (!_quModeOk()) return false;
    const uh57 = userIdForNativeAutofill(userHandle instanceof Uint8Array ? userHandle : new Uint8Array(userHandle || []));
    if (!uh57 || !(prfOutput instanceof Uint8Array) || prfOutput.length !== 32) return false;
    _quPending = {
      kind,
      pMat, userIdKek,
      prfOutput: prfOutput.slice(),
      credentialId: b64uEncode(credentialId),
      credIdHash,
      userHandle57: uh57,
      appTagValue: b64uEncode(uh57.slice(9, 25)),   // user.id に入っている appNameTag.value (設計書 §3.2)
      kdfParamsHash: quKdfParamsHash(envelope.kdfParams),
      at: Date.now(),
    };
    _quPendingTimer = setTimeout(_wipeQuPending, QU_PENDING_TTL_MS);
    return true;
  } catch (e) {
    console.warn("[quick-unlock] hold skipped:", e?.message);
    _wipeQuPending();
    return false;
  }
}

// 端末名は MEK から作った鍵で暗号化してから預ける (labelEnc。 設計書 §3.3、 §10 の 9)。
//   ビジネスは K2 (K1 の入れ替えで変わらない鍵。 encryptedRecovery と同じ選び方)。
async function _quLabelKey() {
  const base = _quIsBusiness() ? (_session?.k2Handle ?? null) : _session?.mekKey;
  if (!base || typeof base.hkdf_derive_mek !== "function") throw new Error("quick unlock: MEK handle 必須");
  return base.hkdf_derive_mek(new TextEncoder().encode("arpass-qu-label-v1"), new TextEncoder().encode("label"));
}
// 2026-11-17: 端末名と一緒に、 その素早い解錠が使うパスキーの credIdHash も入れる (一覧に「Passkey: …」を出すため)。
//   サーバーには読めない (labelEnc の中)。 前の版の画面は中身をそのまま名前として出すので、 名前を先に置き、
//   改行のあとに "pk:<credIdHash>" を続ける (前の版では、 名前のあとに pk:… が続いて見えるだけ。 一覧は 1 行で切れる)。
//   labelEnc はサーバーで 512 文字 (b64url) まで → 平文は 356 バイトまで。 余裕を見て 320 バイトに収める。
const QU_LABEL_PK_SEP = "\npk:";
const QU_LABEL_MAX_BYTES = 320;
const QU_LABEL_MAX_CHARS = 120;
function _quCleanName(label) {
  return String(label || "").replace(/[\r\n]+/g, " ").trim();
}
function _quLabelPlain(label, credIdHash) {
  const tail = (typeof credIdHash === "string" && /^[A-Za-z0-9_-]{8,64}$/.test(credIdHash)) ? QU_LABEL_PK_SEP + credIdHash : "";
  let name = _quCleanName(label).slice(0, QU_LABEL_MAX_CHARS);
  const enc = new TextEncoder();
  while (name && enc.encode(name + tail).length > QU_LABEL_MAX_BYTES) name = name.slice(0, -1);
  return name || tail ? name + tail : "";
}
function _quParseLabel(text) {
  if (typeof text !== "string") return { label: null, credIdHash: null };
  const i = text.lastIndexOf(QU_LABEL_PK_SEP);
  if (i >= 0) {
    const h = text.slice(i + QU_LABEL_PK_SEP.length);
    if (/^[A-Za-z0-9_-]{8,64}$/.test(h)) return { label: text.slice(0, i) || null, credIdHash: h };
  }
  return { label: text || null, credIdHash: null };
}
async function _quEncryptLabel(label, credIdHash = null) {
  const text = _quLabelPlain(label, credIdHash);
  if (!text) return null;
  const key = await _quLabelKey();
  try {
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = key.aes_gcm_encrypt(iv, new TextEncoder().encode(text), new TextEncoder().encode("arpass-qu-label-v1"));
    const out = new Uint8Array(12 + ct.length);
    out.set(iv, 0); out.set(ct, 12);
    return b64uEncode(out);
  } finally { try { key.free(); } catch (_) {} }
}
async function _quDecryptLabel(labelEnc) {
  if (!labelEnc) return null;
  let key = null;
  try {
    const raw = b64uDecode(labelEnc);
    if (raw.length < 12 + 16) return null;
    key = await _quLabelKey();
    const pt = key.aes_gcm_decrypt(raw.slice(0, 12), raw.slice(12), new TextEncoder().encode("arpass-qu-label-v1"));
    return new TextDecoder().decode(pt);
  } catch { return null; }   // Case B で MEK が変わると読めない (名前なしで出す)
  finally { if (key) { try { key.free(); } catch (_) {} } }
}

// ネイティブへ blob を渡し、 保存できたかの返事を待つ (返事が無い = 古いアプリ / 失敗)。
function _quNativeStore(payload) {
  const mh = _iosAutofillMH();
  if (!mh) return Promise.resolve(false);
  return new Promise((resolve) => {
    let done = false;
    const finish = (ok) => {
      if (done) return;
      done = true;
      try { delete globalThis.__arpassQuStored; } catch (_) { globalThis.__arpassQuStored = undefined; }
      resolve(!!ok);
    };
    globalThis.__arpassQuStored = (r) => finish(r && r.ok === true && r.id === payload.id);
    setTimeout(() => finish(false), QU_NATIVE_STORE_TIMEOUT_MS);
    try { mh.postMessage({ action: "storeQuick", ...payload }); } catch (e) { console.warn("[quick-unlock] storeQuick 送信失敗:", e?.message); finish(false); }
  });
}
function _quNativeClear() {
  const mh = _iosAutofillMH();
  if (!mh) return;
  try { mh.postMessage({ action: "clearQuick" }); } catch (_) {}
}

// ドライブを作った直後: 作成に使ったマスターとパスキーから、 マスターで開いたときと同じ 2 つの値を作って持つ。
//   この端末で、 まだ聞いておらず ON でもないときだけ (作成は新しいプロファイルなので、 ふつうは聞く)。
//   createVault から PRF を受け取り、 使い終わったら (持つときは写しを作ってから) 消す (2026-11-13)。
async function _quHoldAfterCreate({ password, userId, prfOutput, credentialId, credIdHash, uv, envelope }) {
  let userIdKek = null, pMat = null, held = false;
  const sess = _session;   // 計算の間にロック → 別のドライブを開いた、 のときに取り違えない
  try {
    if (!_quKindHere() || !uv || !_quModeOk()) return false;
    const st = readQuState();
    if (st.offered || st.on) return false;
    userIdKek = await deriveUserIdKek(userId, password);
    pMat = await derivePMat(password, b64uDecode(envelope.s), envelope.kdfParams);
    if (!sess || _session !== sess) return false;
    held = _quMaybeHold({ pMat, userIdKek, prfOutput, credentialId, credIdHash, userHandle: userId, uv, envelope, path: "AB", restored: false });
    return held;
  } catch (e) {
    console.warn("[quick-unlock] hold after create skipped:", e?.message);
    return false;
  } finally {
    if (!held) { if (pMat) pMat.fill(0); if (userIdKek) userIdKek.fill(0); }
    _wipePrf(prfOutput);
  }
}

// この pMat とパスキーの PRF で、 その版を AB で開けるか (違うマスター・古い値なら false か throw)。 何も書かない。
//   ビジネスは K2 の取り出し (pMat と PRF だけなので、 通れば AB)。 作った鍵はすぐ捨てる。
async function _quOpensAB(env, { pMat, prfOutput, credIdHash }) {
  if (env.m === "business") {
    const k2 = await _extractK2HandleFromBusinessEnvelope(env, { pMat, prfOutput, credIdHash });
    try { k2.free(); } catch (_) {}
    return true;
  }
  const r = await decryptVault(env, { pMat, prfOutput, credIdHash });
  for (const h of [r.mekKey, r.mekHkdfKey, r.signingKey?.handle]) {
    if (h && typeof h.free === "function") { try { h.free(); } catch (_) {} }
  }
  return r.path === "AB";
}

// 2026-11-23 (八巻さん「進めて欲しい」): この端末のパスキーを作り直してドライブに書き込めたあと (addCredentialOnThisDevice /
//   changePasswordUI に opts.quickUnlock を渡したとき)。 前は「マスターパスワードなしで開く」が前のパスキーにつながったまま
//   残り、 次の解錠で前のパスキーを聞いて開けなかった (前のパスキーを消した・別のスマホにある)。 マスターパスワードで
//   開き直すと作り直すので、 2 回目からは使えた。
//   - ON なら、 新しいパスキーにつなぎ直す (前の登録を外して登録し直す。 afterUnlockQuickUnlock と同じ)。
//   - OFF なら、 値を持つだけ (開いたあとのカードの「ON にする」・設定で、 もう一度は聞かない。 10 分で消す)。
//   認証は増やさない: 作ったとき (または 2 回目の認証) に受け取った PRF を使う。 UV が無ければ持たない。
//   確かめは、 書き込んだあとの最新の版を、 このマスターパスワードと新しいパスキーで AB で開けること。
//   返すもの: { action: "none" | "held" | "reenrolled" | "revoked_elsewhere" | "limit_reached", kind?, reason?, offered? }
//     "reenrolled" の reason は "new_passkey" (知らせの文を分ける)。 失敗しても投げない (書き込みは済んでいる)。
async function _quAfterNewPasskey({ password, userId, prfOutput, credentialId, credIdHash, uv, label }) {
  let userIdKek = null, pMat = null, held = false;
  const sess = _session;   // 計算の間にロック → 別のドライブを開いた、 のときに取り違えない
  try {
    if (!sess || !_quKindHere() || !uv || !_quModeOk()) return { action: "none" };
    if (typeof password !== "string" || !password || !(prfOutput instanceof Uint8Array)) return { action: "none" };
    if (!(await _quCompanyAllows())) return { action: "none", code: "company_disabled" };
    const env = sess.lastEnvelope;
    userIdKek = await deriveUserIdKek(userId, password);
    pMat = await derivePMat(password, b64uDecode(env.s), env.kdfParams);
    if (_session !== sess || sess.lastEnvelope !== env) return { action: "none" };
    if (!(await _quOpensAB(env, { pMat, prfOutput, credIdHash }))) return { action: "none", code: "stale" };
    held = _quMaybeHold({ pMat, userIdKek, prfOutput, credentialId, credIdHash, userHandle: userId, uv, envelope: env, path: "AB", restored: false });
    if (!held) return { action: "none" };
    const st = readQuState();
    if (!st.on) return { action: "held", kind: _quPending.kind, offered: !!st.offered };
    const r = await afterUnlockQuickUnlock({ label });
    return r.action === "reenrolled" ? { ...r, reason: "new_passkey" } : r;
  } catch (e) {
    console.warn("[quick-unlock] after new passkey skipped:", e?.code || e?.message);
    if (held) _wipeQuPending();
    held = false;
    return { action: "none", code: e?.code || "failed" };
  } finally {
    if (!held) { if (pMat) pMat.fill(0); if (userIdKek) userIdKek.fill(0); }
  }
}

/**
 * 2026-11-23: 持っている値 (マスターパスワードで最新の版を AB で開けたとき・この端末のパスキーを作り直して書き込めたとき)
 *   で、 もう一度は聞かずに ON にする (開いたあとのカード・設定の「ON にする」)。 値が無い・古い (10 分たった・
 *   このセッションの最新の版を AB で開けない・別のパスキー) なら { ok: false, code: "no_pending" } を返す
 *   (呼び出し側は enableQuickUnlockWithMaster に戻る)。
 */
export async function enableQuickUnlockHeld({ label } = {}) {
  const p = _quPending;
  if (!p || !_session?.lastEnvelope) return { ok: false, code: "no_pending" };
  if (Date.now() - p.at >= QU_PENDING_TTL_MS || p.credIdHash !== _session.currentCredIdHash || p.kind !== _quKindHere()) {
    _wipeQuPending();
    return { ok: false, code: "no_pending" };
  }
  if (!_quModeOk()) return { ok: false, code: "not_eligible" };
  if (!(await _quCompanyAllows())) return { ok: false, code: "company_disabled" };
  let good = false;
  try { good = _quPending === p && (await _quOpensAB(_session.lastEnvelope, { pMat: p.pMat, prfOutput: p.prfOutput, credIdHash: p.credIdHash })); }
  catch (_) { good = false; }
  if (!good || _quPending !== p) {
    if (_quPending === p) _wipeQuPending();
    return { ok: false, code: "no_pending" };
  }
  return enrollQuickUnlock({ label });
}

/** 設定画面・提案の表示用。 */
export function quickUnlockStatus() {
  const st = readQuState();
  return {
    supported: !!_quKindHere(),
    kind: _quKindHere(),
    personal: _quModeOk(),          // 対象のドライブか (個人 / ビジネスの社員)。 名前は段階 2 のまま
    business: _quIsBusiness(),
    on: st.on,
    offered: st.offered,
    enrolled: !!st.enrollment,
    enrollmentId: st.enrollment?.id ?? null,
    pending: !!_quPending,
  };
}

// ビジネスの社員: 会社が素早い解錠を許しているか (サーバも enroll / eval で確かめる。 これは提案を出すかの判断用)。
async function _quCompanyAllows() {
  if (!_quIsBusiness()) return true;
  try {
    const j = await corpInfoUI();
    return j?.member ? j.member.quickUnlockAllowed !== false && !j.member.isAdmin : false;
  } catch { return false; }
}

/**
 * マスターで開いた直後に app-main から呼ぶ。 何をすべきかを返す:
 *   "offer"            この端末でまだ聞いていない → 提案を出す (enrollQuickUnlock / declineQuickUnlockOffer)
 *   "reenrolled"       ON の端末で、 マスター変更・Recovery 再発行・パスキーの作り直しで切れていた → 作り直した
 *   "revoked_elsewhere" ON の端末で、 別の端末から外されていた / 「すべて外す」で切れていた → OFF にした
 *   "limit_reached"    作り直したいが 10 台ある
 *   "none"             何もしない (今の登録が生きている、 または対象外)
 * 2026-11-23: "reenrolled" と "revoked_elsewhere" は kind ("browser" / "native") も返す (知らせの文を端末で分ける。
 *   ブラウザに「この iPhone」と出ていた)。 "reenrolled" は reason も返す (動きは変えない):
 *   "rotated"          マスターパスワードの変更・Recovery の作り直し (両方当てはまるときもこれ)
 *   "passkey_changed"  生きている登録で、 パスキーだけが変わった (別の端末のパスキーで開いた。 期限切れでも dead でもない)
 *   "other"            期限切れ・値が古い (dead)・種類が変わった など
 */
export async function afterUnlockQuickUnlock({ label } = {}) {
  if (_quCreateHold) { const p = _quCreateHold; _quCreateHold = null; try { await p; } catch (_) {} }
  if (!_quPending) return { action: "none" };
  const kind = _quPending.kind;
  if (!(await _quCompanyAllows())) { _wipeQuPending(); return { action: "none", code: "company_disabled" }; }
  const st = readQuState();
  if (!st.on) {
    if (!st.offered) return { action: "offer", kind: _quPending.kind };
    _wipeQuPending();
    return { action: "none" };
  }
  // ON の端末: 今の登録がまだ使えるか確かめる。
  const enr = st.enrollment;
  let list;
  try {
    list = await quListApi(_session.signingState, { self: enr?.id ?? null });
  } catch (e) {
    console.warn("[quick-unlock] list failed (登録はそのまま):", e?.message);
    _wipeQuPending();
    return { action: "none" };
  }
  const alive = enr && list.devices.some((d) => d.id === enr.id);
  const sameCred = enr && enr.credIdHash === _quPending.credIdHash;
  const sameKind = enr && enr.kind === _quPending.kind;
  // ブラウザ: マスターで開くたびに、 古い登録を外して登録し直す (「マスターを打ってから 90 日」。 設計書 §3.5)。
  const browserRefresh = _quPending.kind === "browser" && alive && sameCred;
  if (alive && sameCred && sameKind && !browserRefresh && !enr.dead) {
    _wipeQuPending();
    return { action: "none" };
  }
  // 切れていた。 作り直すのは、 マスターの変更・Recovery の再発行 (epoch が上がった理由がそれ)、 この端末の
  //   パスキーが変わったとき、 ブラウザの期限切れ・登録し直し。 1 台だけ外された・「すべて外す」で切れたときは
  //   作り直さない。
  const epochMoved = enr ? list.epoch !== enr.epoch : false;
  const credChanged = enr ? !sameCred : true;
  const rotated = epochMoved && (list.epochReason === "master_change" || list.epochReason === "recovery_reissue");
  const expired = !!(enr?.expiresAt && Date.parse(enr.expiresAt) <= Date.now());
  if (!alive && !rotated && !expired) {
    writeQuState({ ...st, on: false, enrollment: null });
    if (enr?.kind === "native") _quNativeClear();
    _wipeQuPending();
    return { action: "revoked_elsewhere", kind: enr?.kind || kind };
  }
  // なぜ作り直すか (知らせの文を分けるだけ。 作り直すことは変えない)
  const reason = rotated ? "rotated"
    : (alive && credChanged && sameKind && !expired && !enr?.dead) ? "passkey_changed"
    : "other";
  if (alive && enr) {
    try { await quRevokeApi(_session.signingState, enr.id); } catch (_) { /* 後片付け。 失敗しても作り直す */ }
  }
  const r = await enrollQuickUnlock({ label, auto: true });
  if (r.ok) return browserRefresh && !credChanged && !enr?.dead ? { action: "refreshed", kind } : { action: "reenrolled", kind, reason };
  return { action: r.code === "limit_reached" ? "limit_reached" : "none", ...r };
}

// ---------------------------------------------------------------------------
// 素早い解錠で開く (段階 3: PC のブラウザ・Android の TWA・iPhone アプリ本体。 設計書 §3.4)
// ---------------------------------------------------------------------------

/** この端末で、 マスター無しで開けるか。 "browser" / "native" / null。 解錠画面のボタンを出すかの判断用。 */
export function quickUnlockAvailableHere() {
  const st = readQuState();
  const e = st.enrollment;
  if (!st.on || !e || e.dead) return null;
  if (e.kind === "browser") {
    if (_iosAutofillMH()) return null;
    if (!e.iv || !e.ct || !e.appTagValue || !e.credId) return null;
    // 端末側の期限は案内のためだけ (守りはサーバの expiresAt と KV の expiration)。
    if (e.expiresAt && Date.parse(e.expiresAt) <= Date.now()) return null;
    return "browser";
  }
  if (e.kind === "native") return quickUnlockNativeReadSupported() ? "native" : null;
  return null;
}

// iPhone アプリ本体: Keychain (.biometryCurrentSet) の値を Face ID で読んでもらう。 キャンセル・失敗は null。
function _quNativeRead() {
  const mh = _iosAutofillMH();
  if (!mh) return Promise.resolve(null);
  return new Promise((resolve) => {
    let done = false;
    const finish = (v) => {
      if (done) return;
      done = true;
      try { delete globalThis.__arpassQuRead; } catch (_) { globalThis.__arpassQuRead = undefined; }
      resolve(v);
    };
    globalThis.__arpassQuRead = (r) => finish(r && r.ok === true ? r : null);
    setTimeout(() => finish(null), 90000);
    try { mh.postMessage({ action: "readQuick" }); } catch (_) { finish(null); }
  });
}

// 使えなくなった登録: この端末の blob を使わないようにする。 ON のままにして、 次にマスターで開いたとき
//   afterUnlockQuickUnlock が作り直す (マスター変更・期限切れ・値が古い) か OFF にする (外された) かを決める。
function _quMarkDead() {
  const st = readQuState();
  if (!st.enrollment) return;
  const e = { ...st.enrollment, dead: true };
  delete e.iv; delete e.ct;
  writeQuState({ ...st, enrollment: e });
  if (e.kind === "native") _quNativeClear();
}

function _quErr(code, original) {
  const e = new Error(code);
  e.code = code;
  if (original) e.original = original;
  return e;
}

/**
 * マスター無しで開く。 履歴はさかのぼらず、 最新の版だけを AB で開く (古い pMat は古い版なら開けてしまうので)。
 *   失敗したら throw (code: qu_*)。 呼び出し側はマスター入力に戻す。
 *   - qu_not_found: サーバが答えない (外された・期限切れ・マスター変更など)。 blob を使わないようにする。
 *   - qu_stale: y は返ったのに開けない (値が古い)。 blob を使わないようにする。 次のマスター解錠で作り直す。
 *   - qu_network / qu_cancelled / qu_wrong_passkey / qu_uv_required: blob はそのまま。
 */
export async function unlockWithQuick() {
  assertRustCryptoUsable();
  const kind = quickUnlockAvailableHere();
  if (!kind) throw _quErr("qu_unavailable");
  const st = readQuState();
  const enr = st.enrollment;
  const profileId = activeQuProfileId();
  if (!profileId) throw _quErr("qu_unavailable");

  let prfOutput, userHandle, credentialId, credIdHash, iv, ct, appTagValue, idB64;
  try {   // PRF は、 開けても開けなくても (UV なし・別のパスキー・通信・古い値) 最後に消す
  if (kind === "browser") {
    let a;
    try {
      a = await authenticateWithPasskey(b64uDecode(enr.credId), { userVerification: "required" });
    } catch (e) {
      throw _quErr(e?.name === "NotAllowedError" ? "qu_cancelled" : (e?.code || "qu_passkey_failed"), e);
    }
    if (!a.uv) throw _quErr("qu_uv_required");
    credentialId = a.credentialId; prfOutput = a.prfOutput; userHandle = a.userHandle;
    credIdHash = await credentialIdToHash(credentialId);
    if (credIdHash !== enr.credIdHash || !userHandle || !isUserIdV7(userHandle)) throw _quErr("qu_wrong_passkey");
    iv = b64uDecode(enr.iv); ct = b64uDecode(enr.ct); appTagValue = enr.appTagValue; idB64 = enr.id;
  } else {
    const n = await _quNativeRead();
    if (!n) throw _quErr("qu_cancelled");
    if (n.profileId !== profileId || !n.iv || !n.ct) throw _quErr(!n.iv ? "qu_stale" : "qu_unavailable");
    prfOutput = b64uDecode(n.prf); userHandle = b64uDecode(n.userHandle); credentialId = b64uDecode(n.credId);
    credIdHash = n.credIdHash; iv = b64uDecode(n.iv); ct = b64uDecode(n.ct); appTagValue = n.appTagValue; idB64 = n.id;
  }
  const idBytes = b64uDecode(idB64);

  // サーバの答え y (nonce は使い捨て。 どの理由でも 404 は同じ)
  let y;
  try {
    const nonce = await quChallengeApi(idB64);
    const sig = await quSign(prfOutput, idBytes, b64uDecode(nonce));
    y = b64uDecode(await quEvalApi(idB64, nonce, b64uEncode(sig)));
  } catch (e) {
    if (e?.status === 404) { _quMarkDead(); throw _quErr("qu_not_found", e); }
    throw _quErr("qu_network", e);
  }
  let opened;
  try {
    opened = await quOpen({ prfOutput, y, id: idBytes, credIdHash, appTagValue, profileId, iv, ct });
  } catch (e) {
    _quMarkDead();
    throw _quErr("qu_stale", e);
  } finally {
    y.fill(0);
  }
  try {
    const dec = await decodeUserIdV7(userHandle, { userIdKek: opened.userIdKek });
    const meta = readMeta();
    const hasMeta = !!meta?.appNameTag;
    const appNameTag = hasMeta ? meta.appNameTag : dec.appNameTag;
    const txid = await resolveLatestTxIdForUnlock(hasMeta ? meta : { appNameTag });
    if (!txid) throw _quErr("qu_network");
    let outerHandle = null;
    try { outerHandle = await importOuterKeyAsHandle(dec.outerKey.slice()); } catch (_) { outerHandle = null; }
    let envelope;
    try {
      ({ envelope } = await fetchEnvelope(txid, outerHandle ?? dec.outerKey));
    } catch (e) {
      if (/Outer envelope decryption failed/.test(e?.message || "")) { _quMarkDead(); throw _quErr("qu_stale", e); }
      throw _quErr("qu_network", e);
    }
    const h = quKdfParamsHash(envelope.kdfParams);
    if (h.length !== opened.kdfParamsHash.length || h.some((v, i) => v !== opened.kdfParamsHash[i])) {
      _quMarkDead(); throw _quErr("qu_stale");
    }
    let r;
    try {
      r = await decryptVaultAuto(envelope, { pMat: opened.pMat, prfOutput, credIdHash });
    } catch (e) {
      // ビジネスの K1 待ちなどは「値が古い」ではない (マスターでも同じ結果になる)。 そのまま返す。
      if (e?.code && ["k1_pending", "k1_fetch_error", "fetch_error", "not_member", "revoked", "company_inactive"].includes(e.code)) throw e;
      _quMarkDead(); throw _quErr("qu_stale", e);
    }
    if (r.path !== "AB") { _quMarkDead(); throw _quErr("qu_stale"); }

    if (!hasMeta) {
      writeMeta({ appNameTag, credentialId: b64uEncode(credentialId), credIdHash, latestTxId: txid });
    } else if (meta.credentialId !== b64uEncode(credentialId)) {
      patchMeta({ credentialId: b64uEncode(credentialId), credIdHash });
    }
    if (outerHandle && typeof outerHandle.free === "function") { try { outerHandle.free(); } catch (_) {} }
    await openSession({
      vault: r.vault, mekKey: r.mekKey, mekHkdfKey: r.mekHkdfKey ?? null,
      outerKeyBytes: dec.outerKey, appNameTag, recoveryMaterial: null,
      credIdHash, credentialId, latestTxId: txid, lastEnvelope: envelope, restoredFromHistory: null,
      k2Handle: r.k2Handle ?? null, signingKey: r.signingKey ?? null,
      empPrivKey: r.empPrivKey ?? null, empPrivHandle: r.empPrivHandle ?? null, k1Version: r.k1Version ?? null,
    });
    patchMeta({ latestTxId: txid });
    if (kind === "browser") provisionAndroidAutofill({ credentialId, userHandle });
    registerIosAutofillIdentities(r.vault);
    return { vault: r.vault, latestTxId: txid, path: "AB", quick: true };
  } finally {
    opened.pMat.fill(0);
    opened.userIdKek.fill(0);
  }
  } finally {
    _wipePrf(prfOutput);
  }
}

/** 提案を断った (設定からいつでも ON にできる)。 */
export function declineQuickUnlockOffer() {
  patchQuState({ offered: true });
  _wipeQuPending();
}

/**
 * この端末を登録する (マスターで開いた直後の値を使う)。
 * @returns {Promise<{ok:true, id:string} | {ok:false, code:string, count?:number, limit?:number}>}
 */
export async function enrollQuickUnlock({ label, auto = false } = {}) {
  const p = _quPending;
  if (!p) return { ok: false, code: "no_pending" };
  if (!_session?.signingState || !_quModeOk()) { _wipeQuPending(); return { ok: false, code: "not_eligible" }; }
  const kind = p.kind;
  if (!kind || kind !== _quKindHere()) { _wipeQuPending(); return { ok: false, code: "not_supported" }; }
  const profileId = activeQuProfileId();
  if (!profileId) { _wipeQuPending(); return { ok: false, code: "no_profile" }; }
  const idBytes = crypto.getRandomValues(new Uint8Array(16));
  const id = b64uEncode(idBytes);
  let y = null;
  try {
    const Q = await quPublicKey(p.prfOutput, idBytes);
    const labelEnc = await _quEncryptLabel(label, p.credIdHash);
    let res;
    try {
      res = await quEnrollApi(_session.signingState, { id, Q: b64uEncode(Q), kind, labelEnc });
    } catch (e) {
      if (e?.code === "limit_reached") {
        // 10 台ある。 値は持ったまま (一覧から外したら、 そのまま登録し直せる)。
        return { ok: false, code: "limit_reached", count: e.count, limit: e.limit };
      }
      if (e?.status === 403) {
        // ビジネス: 管理者のドライブ・会社が止めている・退社済み (サーバが判断)。 この端末では聞き直さない。
        patchQuState({ offered: true, on: false });
        _wipeQuPending();
        return { ok: false, code: e.code || "not_allowed" };
      }
      throw e;
    }
    y = b64uDecode(res.y);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const ct = await quSeal({
      prfOutput: p.prfOutput, y, id: idBytes, credIdHash: p.credIdHash, appTagValue: p.appTagValue,
      profileId, iv, pMat: p.pMat, userIdKek: p.userIdKek, kdfParamsHash: p.kdfParamsHash,
    });
    y.fill(0); y = null;
    if (kind === "native") {
      const stored = await _quNativeStore({
        id, credId: p.credentialId, credIdHash: p.credIdHash, iv: b64uEncode(iv), ct: b64uEncode(ct),
        appTagValue: p.appTagValue, profileId, apiBase: location.origin,
        prf: b64uEncode(p.prfOutput), userHandle: b64uEncode(p.userHandle57),
      });
      if (!stored) {
        // ネイティブが保存できなかった → サーバの登録も取り消す (使えない登録を残さない)。
        try { await quRevokeApi(_session.signingState, id); } catch (_) {}
        return { ok: false, code: "native_store_failed" };
      }
    }
    // ブラウザは blob (iv / ct) を quick-unlock.js の保存先にだけ置く (設計書 §3.7。 native は Keychain なので置かない)。
    writeQuState({
      offered: true, on: true,
      enrollment: {
        id, kind, credId: p.credentialId, credIdHash: p.credIdHash, epoch: res.epoch,
        createdAt: res.createdAt, expiresAt: res.expiresAt ?? null,
        ...(kind === "browser" ? { iv: b64uEncode(iv), ct: b64uEncode(ct), appTagValue: p.appTagValue } : {}),
      },
    });
    console.log("[quick-unlock] enrolled" + (auto ? " (作り直し)" : "") + " id=" + id.slice(0, 6) + "…");
    _wipeQuPending();
    return { ok: true, id };
  } catch (e) {
    console.warn("[quick-unlock] enroll failed:", e?.code || e?.message);
    _wipeQuPending();
    return { ok: false, code: e?.code || "enroll_failed" };
  } finally {
    if (y) y.fill(0);
  }
}

/**
 * 設定から ON にする。 マスターで開いた直後の値が無いので、 マスター (state.password か入力) と
 *   パスキー (UV 必須) で作り直す。 今のセッションの最新の版を AB で開けることを確かめてから持つ。
 */
export async function enableQuickUnlockWithMaster(password, { label } = {}) {
  if (!_session?.lastEnvelope || !_quModeOk()) return { ok: false, code: "not_eligible" };
  if (!_quKindHere()) return { ok: false, code: "not_supported" };
  if (!(await _quCompanyAllows())) return { ok: false, code: "company_disabled" };
  if (typeof password !== "string" || !password) return { ok: false, code: "master_required" };
  const credIdHint = readMeta()?.credentialId ? b64uDecode(readMeta().credentialId) : null;
  const { credentialId, prfOutput, userHandle, uv } = await authenticateWithPasskey(credIdHint, { userVerification: "required" });
  try {   // PRF は _quMaybeHold が写しを持つので、 どの終わり方でも最後に消す
  if (!uv) return { ok: false, code: "uv_required" };
  if (!userHandle || !isUserIdV7(userHandle)) return { ok: false, code: "passkey_not_v7" };
  const credIdHash = await credentialIdToHash(credentialId);
  const env = _session.lastEnvelope;
  let userIdKek = null, pMat = null, held = false;
  try {
    userIdKek = await deriveUserIdKek(userHandle, password);
    pMat = await derivePMat(password, b64uDecode(env.s), env.kdfParams);
    // 確かめ: この pMat とパスキーで、 セッションの最新の版を AB で開けること (違うマスターなら登録しない)。
    //   ビジネスは K2 の取り出し (pMat と PRF だけなので AB しか通らない)。
    if (!(await _quOpensAB(env, { pMat, prfOutput, credIdHash }))) return { ok: false, code: "stale" };
    held = _quMaybeHold({ pMat, userIdKek, prfOutput, credentialId, credIdHash, userHandle, uv, envelope: env, path: "AB", restored: false });
    if (!held) return { ok: false, code: "not_eligible" };
    return await enrollQuickUnlock({ label });
  } catch (e) {
    console.warn("[quick-unlock] enable failed:", e?.code || e?.message);
    return { ok: false, code: /no wrap could be opened|no wrap opened/.test(e?.message || "") ? "master_wrong" : (e?.code || "enroll_failed") };
  } finally {
    if (!held) { if (pMat) pMat.fill(0); if (userIdKek) userIdKek.fill(0); }
  }
  } finally {
    _wipePrf(prfOutput);
  }
}

/** この端末で OFF にする: 自分の登録を取り消し、 blob を消す (設計書 §3.6)。 */
export async function disableQuickUnlockHere() {
  const st = readQuState();
  if (st.enrollment?.id && _session?.signingState) {
    await quRevokeApi(_session.signingState, st.enrollment.id);
    _quNoteRemoved(st.enrollment.id);
  }
  if (_iosAutofillMH()) _quNativeClear();
  writeQuState({ ...st, offered: true, on: false, enrollment: null });
  _wipeQuPending();
  return { ok: true };
}

// 2026-11-17: 名前を変えた直後に、 サーバーがまだ前の名前 (変える前に読んだ labelEnc) を返したときだけ、 手元で変えた
//   名前を出す (KV は最大 1 分ほど古い値を返すことがある)。 変えたあとに読み直した一覧で、 前の名前に戻って見えないように。
//   サーバーが別の値 (変えた名前、 または ほかの端末がそのあと変えた名前) を返したら、 そちらを出して控えは捨てる。
const QU_RENAMED_HOLD_MS = 2 * 60 * 1000;
const _quRenamed = new Map();   // id → { before, labelEnc, at }
function _quRenamedLabelEnc(d, now = Date.now()) {
  const r = _quRenamed.get(d.id);
  if (!r) return d.labelEnc;
  if (now - r.at >= QU_RENAMED_HOLD_MS || d.labelEnc !== r.before) { _quRenamed.delete(d.id); return d.labelEnc; }
  return r.labelEnc;
}

// 2026-11-13: KV の list は、 書き足しや削除を最大 1 分ほど遅れて返すことがある。 「外す」の直後に一覧を読み直すと、
//   外した行がまだ出ることがある。 この画面で外した id は、 しばらく一覧から除く (「すべて外す」は、 サーバーが
//   epoch で除くので要らない)。 ON にした直後の行は、 サーバーが ?self= で直接確かめて足す (list.js)。
const QU_REMOVED_HIDE_MS = 3 * 60 * 1000;
const _quRemovedAt = new Map();   // id → 外した時刻 (ms)
function _quNoteRemoved(id) { if (id) _quRemovedAt.set(id, Date.now()); }
function _quHiddenAsRemoved(d, now = Date.now()) {
  const t = _quRemovedAt.get(d.id);
  return t != null && now - t < QU_REMOVED_HIDE_MS;
}

// 素早い解錠の行が使うパスキー (2026-11-17)。 名前は金庫の「登録されている端末」(vault.credentials) から引く。
//   今の版の包み (envelope の w.b) にそのパスキーが無ければ、 ドライブから外されている。 素早い解錠は
//   マスター + そのパスキー (AB) で開くので、 外されたパスキーの素早い解錠はもう開けない。
//   state: "ok" | "removed" | "unknown" (前の版で登録した、 ほかの端末の行)
function _quPasskeyBinding(credIdHash, credentials, wrapHashes) {
  if (!credIdHash) return { state: "unknown", credIdHash: null, name: null };
  const row = credentials.find((c) => (c?.credIdHash || c?.id) === credIdHash) || null;
  const name = typeof row?.name === "string" && row.name ? row.name : null;
  if (wrapHashes && !wrapHashes.has(credIdHash)) return { state: "removed", credIdHash, name };
  return { state: "ok", credIdHash, name };
}

/** 一覧 (端末名は端末側で戻す)。 各行に、 その素早い解錠が使うパスキー (passkey) も付ける。 */
export async function listQuickUnlockDevices() {
  if (!_session?.signingState) throw new Error("locked — unlock first");
  const enr = readQuState().enrollment || null;
  const myId = enr?.id ?? null;
  const r = await quListApi(_session.signingState, { self: myId });
  const credentials = Array.isArray(_session?.vault?.credentials) ? _session.vault.credentials : [];
  const wb = _session?.lastEnvelope?.w?.b;
  const wrapHashes = Array.isArray(wb) ? new Set(wb.map((w) => w?.h).filter(Boolean)) : null;
  const devices = [];
  const now = Date.now();
  for (const d0 of r.devices || []) {
    if (_quHiddenAsRemoved(d0, now)) continue;
    const d = { ...d0, labelEnc: _quRenamedLabelEnc(d0, now) };
    const info = _quParseLabel(await _quDecryptLabel(d.labelEnc));
    const isThisDevice = d.id === myId;
    // この端末の行は、 手元の登録 (blob と一緒に控えた credIdHash) で分かる (前の版で登録した行も)
    const pkHash = (isThisDevice && enr?.credIdHash) || info.credIdHash || null;
    devices.push({ ...d, label: info.label, isThisDevice, passkey: _quPasskeyBinding(pkHash, credentials, wrapHashes) });
  }
  return { epoch: r.epoch, limit: r.limit, devices };
}

/**
 * 行の名前を変える (2026-11-17)。 この端末の行も、 ほかの端末の行も。 例: 「会社の VM」「自宅の Mac」。
 *   同期パスキーは何台もの端末で同じものなので、 行をパスキーの名前にすると外したい端末を見分けられない。
 *   そのため名前は利用者が付け、 パスキーは「Passkey: …」の行で別に出す。
 * - 名前は今までどおり labelEnc (MEK 由来の鍵で暗号化) で預ける。 サーバーには平文を出さない。
 * - 今の labelEnc を読み、 末尾の印 ("\npk:<credIdHash>" = 結び付いたパスキー) をそのまま残す。
 *   印の無い古い行は名前だけ (印を足さない)。
 * - 空の名前は送らない (code qu_name_empty)。 長い名前は enroll と同じく 120 字・印と合わせて 320 バイトまでに切る。
 * - 結び付いたパスキーがドライブから外された行 (もう開けない) は変えない (code qu_passkey_removed)。
 *   外した (取り消した) 行・使えない行はサーバーが 404 (code not_found) を返す。
 * @returns {Promise<{ok:true, label:string, cut:boolean}>} label は預けた名前 (切ったときは cut: true)
 */
export async function renameQuickUnlockDevice(id, label) {
  if (!_session?.signingState) throw new Error("locked — unlock first");
  const name = _quCleanName(label);
  if (!name) { const e = new Error("quick unlock: empty name"); e.code = "qu_name_empty"; throw e; }
  // 一覧から今の labelEnc を読む (self= で、 KV の list にまだ出ない行もサーバーが直接確かめる)
  const r = await quListApi(_session.signingState, { self: id });
  const d0 = (r.devices || []).find((x) => x.id === id);
  if (!d0 || _quHiddenAsRemoved(d0)) { const e = new Error("quick unlock: not found"); e.code = "not_found"; throw e; }
  const info = _quParseLabel(await _quDecryptLabel(_quRenamedLabelEnc(d0)));
  const enr = readQuState().enrollment || null;
  const pkHash = (d0.id === enr?.id && enr?.credIdHash) || info.credIdHash || null;
  const credentials = Array.isArray(_session?.vault?.credentials) ? _session.vault.credentials : [];
  const wb = _session?.lastEnvelope?.w?.b;
  const wrapHashes = Array.isArray(wb) ? new Set(wb.map((w) => w?.h).filter(Boolean)) : null;
  if (_quPasskeyBinding(pkHash, credentials, wrapHashes).state === "removed") {
    const e = new Error("quick unlock: passkey removed"); e.code = "qu_passkey_removed"; throw e;
  }
  const labelEnc = await _quEncryptLabel(name, info.credIdHash);
  await quRenameApi(_session.signingState, id, labelEnc);
  _quRenamed.set(id, { before: d0.labelEnc ?? null, labelEnc, at: Date.now() });
  const saved = _quParseLabel(_quLabelPlain(name, info.credIdHash)).label || "";
  return { ok: true, label: saved, cut: saved !== name };
}

/** 1 台を外す。 この端末なら blob も消す。 */
export async function revokeQuickUnlockDevice(id) {
  if (!_session?.signingState) throw new Error("locked — unlock first");
  await quRevokeApi(_session.signingState, id);
  _quNoteRemoved(id);
  const st = readQuState();
  if (st.enrollment?.id === id) {
    _quNativeClear();
    writeQuState({ ...st, on: false, enrollment: null });
  }
  return { ok: true };
}

/** すべて外す (epoch を上げる)。 この端末も OFF になる。 */
export async function revokeAllQuickUnlock() {
  if (!_session?.signingState) throw new Error("locked — unlock first");
  const r = await quRevokeAllApi(_session.signingState, "user");
  const st = readQuState();
  _quNativeClear();
  writeQuState({ ...st, on: false, enrollment: null });
  return { ok: true, epoch: r.epoch };
}

/**
 * マスターの変更・Recovery の再発行の前に呼ぶ: epoch を上げ、 このアカウントの素早い解錠をすべて無効にする。
 *   失敗したら throw し、 呼び出し側は先へ進まない (fail-closed。 設計書 §3.6)。 古い blob は、 マスターを
 *   変える前の古い版なら開けてしまうので、 取り消しは後片付けではなく唯一の守り。
 *   YubiKey モード (マスターが無く、 素早い解錠を登録できない) では何もしない。
 */
// 2026-11-13: マスターの変更と Recovery の再発行 (Case A / B) は、 素早い解錠の epoch を上げ (全端末の
//   素早い解錠を外す)、 新しいパスキーを作ってから書き込む。 その書き込みが、 お試しの使い切り・ご利用額の
//   上限・凍結で断られると、 マスターは変わらないのに素早い解錠がすべて外れ、 使われないパスキーが端末に
//   残っていた (staging の iPhone、 お試し 4 回を使い切ったドライブで)。 書き込めるかを先に /api/balance
//   (書き込みと同じ判定 canWrite。 会社の社員は管理者の値) で確かめ、 書けなければ何もせずに、 書き込みと
//   同じ code で止める (画面は登録料・お支払いの案内を出す)。 確かめられなかったとき (通信の失敗など) は
//   止めずに進む — 書き込みでも同じ code で断られるので、 前と同じ動きになるだけ。
async function _assertCanWriteOrThrow() {
  _assertNoPendingMigration();
  let j = null;
  try {
    j = await _getBalanceSettlingVoucher();
  } catch (e) {
    console.warn("[write-precheck] balance を確かめられなかった — そのまま進む:", e?.message);
    return;
  }
  if (!j || j.canWrite !== false) return;
  const reason = j.writeBlockedReason || "insufficient_credits";
  const code = reason === "frozen" ? "vault_frozen" : reason;
  // 文言は書き込みで断られたときのサーバーの文と同じ (BC の後の Master 設定などは e.message を出す)
  const msg = { registration_required: "registration fee not paid", vault_frozen: "Account is frozen" }[code]
    || "insufficient credits";
  const err = new Error(msg);
  err.code = code;
  err.status = code === "vault_frozen" ? 423 : 402;
  err.account = j;
  throw err;
}

async function _quBumpEpochOrThrow(reason, signingState = _session?.signingState) {
  if (_session?.lastEnvelope?.m === "hwkey") return null;
  try {
    const r = await quRevokeAllApi(signingState, reason);
    return r.epoch;
  } catch (e) {
    console.error("[quick-unlock] epoch bump failed — 中止:", e?.code || e?.message);
    const err = new Error("qu_epoch_failed");
    err.code = "qu_epoch_failed";
    err.original = e;
    throw err;
  }
}

export async function createVault(password, userDisplayName, captchaToken = null, opts = {}) {
  assertRustCryptoUsable();  // Stage 2 Phase C: WASM 不在なら WebAuthn 前に止める (同期、 await なし)
  if (!password) throw new Error("password required");
  // Phase 7.1-G: opts.mode = "personal" | "business" | "admin" を受け付ける
  //   business / admin の時は opts.companyId も渡す (= 招待 link から取得済)
  const mode = opts.mode || "personal";
  const companyId = opts.companyId || null;
  // 1. Recovery Secret 生成 (画面に 1 度表示)
  const { generateRecoverySecret } = await import("/lib/vault-crypto.js?v=0972c87e");
  const recoverySecret = generateRecoverySecret();
  const recoveryMaterial = deriveRMat(recoverySecret);
  const appNameTag = deriveAppNameTag(recoveryMaterial);  // {name,value}
  // 2. Passkey user.id (WebAuthn 内部識別子)
  //   envelope v7: 全モード (personal / business / admin) で user.id に v7 ペイロード
  //   (version + appNameTag + outerKey、57 byte) を焼き込む → 新端末でも localStorage /
  //   Recovery 無しに outer 鍵へ到達できる。encryptVaultBusiness も outer 鍵 / appNameTag を
  //   deriveOuterKeyBytes(rMat) / deriveAppNameTag(rMat) で導出する (encryptVault と同一) ため、
  //   v7 user.id 機構は business でもそのまま機能する (docs/envelope-v7-spec.md §0)。
  // v8: per-credential nonce で user.id を一意化 (同期パスキー衝突→置換の防止)
  const userId = await encodeUserIdV8(appNameTag, deriveOuterKeyBytes(recoveryMaterial), password);
  // 3. Passkey 作成 → PRF (discoverable 必須 — 新端末で userHandle を読むため)
  const { credentialId, prfOutput, uv: _createUv, store: _createStore } = await createPasskey(userId, userDisplayName, {
    requireResidentKey: true,
    ..._followupOpts(opts),   // 2 回目の認証の前後に画面の案内を出す / 消す
  });
  // PRF は最後に _quHoldAfterCreate へ渡し、 そちらが使い終わったら消す。 それより前に止まったら、 ここで消す。
  let _prfHandedOff = false;
  // 2026-11-21: 書き込みの前に止まった・書き込みが確かに失敗したときは、 作ったパスキーはどのドライブでも使わないので、
  //   パスワードマネージャーに消すよう伝える (返事が無かった書き込みは、 できているかもしれないので伝えない)
  let _cvWriteAttempted = false, _cvWritten = false;
  try {
  const credIdHash = await credentialIdToHash(credentialId);
  // 4. 空 vault → v5 envelope (credentials リストにこの端末を 1 個目として登録)
  // Phase 7.1-G: business mode の場合は mode + companyId を vault に焼き、
  //              admin / business 共に encryptedRecovery を inject **しない** (= admin が
  //              社員 Recovery を集約保管する設計のため社員 vault は持たない)
  const vault = emptyVault(mode, companyId);
  vault.credentials = [{
    credIdHash,
    credentialId: b64uEncode(credentialId),   // 2026-11-21: 外したり入れ替えたりしたとき、 パスワードマネージャーに伝えるため
    name: userDisplayName,
    addedAt: new Date().toISOString(),
    ...(_createStore ? { store: _createStore } : {}),
  }];
  // Phase 7.2-B (α): business mode は K1/K2 split + ECIES wrap of K1 to server pubkey
  //   Recovery は社員自身が持つ (= Personal mode 同様 encryptedRecovery を inject)
  let enc;
  if (mode === "business") {
    if (!companyId) throw new Error("business mode requires companyId");
    // Phase 7.2-B v2: K1 は admin が後で server 経由で配布する。
    //   初回 signup 時はランダム K1 で body を暗号化、 admin 承認後の通常 unlock では
    //   server から fetch-enc-k1 で取り戻す。 admin 配布前は member は body を読めない。
    //   (= 「Admin の承認待ち」状態のあいだはこの envelope は復号不能)
    // Phase 7.2-B v2.6 hotfix: opts.k1Pending を bizCtx に forward。
    //   member signup (= 招待コード経由) は ZERO_K1 placeholder で envelope を作成し、
    //   admin の K1 配布後に tryTransitionFromPending で real K1 に置換する。
    //   admin signup (= 初回 corp 作成) は random K1 を生成し、 自分用 enc_K1 として保管。
    enc = await encryptVaultBusiness(vault, password, prfOutput, recoveryMaterial, credIdHash, {
      companyId,
      k1Pending: !!opts.k1Pending,
      // v2: initialK1 を省略 → encryptVaultBusiness 内で random 生成
      //   (admin signup の場合のみ。 k1Pending=true なら ZERO_K1 が使われ initialK1 は無視)
    }, recoverySecret);
    // 増分1: enc.k2 (raw) / k2AesKey / k2HkdfKey は廃止、 K2 は handle のみ。
    //   encryptedRecovery は encryptVaultBusiness 内で body に inject 済。
    //   in-memory vault には K2 handle 経由で同等の encryptedRecovery を再生成。
    if (recoverySecret && enc.k2Handle) {
      try {
        // 修正(recovery K1非依存化): K2 由来鍵で保護 (transition/rotation 後も再表示可能)。
        vault.encryptedRecovery = await encryptRecoveryWithMek(recoverySecret, enc.k2Handle);
      } catch (e) {
        console.warn("[createVault business] encryptedRecovery inject failed (non-fatal):", e?.message);
      }
    }
  } else {
    // personal / admin: 従来通り encryptedRecovery を inject
    const recoveryToInject = recoverySecret;
    // 2026-11-15: 個人の通常モードは、 マスターの写しも最初の書き込みに入れる (設計書 7 章「3 を作る」。 既定で入れる)
    const _masterCopy = (mode === "personal" && opts.masterCopy !== false) ? { lang: opts.masterLang ?? null } : null;
    enc = await encryptVault(vault, password, prfOutput, recoveryMaterial, credIdHash, recoveryToInject, { masterCopy: _masterCopy });
    // 書き込んだ本体と同じく、 session の vault にも入れる (encryptVault は別のオブジェクトに足すので。 7.0w-AS と同じ)
    if (_masterCopy && enc.mekHkdfKey) {
      try {
        vault.encryptedMaster = await encryptMasterWithMek(password, _masterCopy.lang, enc.mekHkdfKey);
      } catch (e) {
        console.warn("[createVault personal] encryptedMaster inject failed (non-fatal):", e?.message);
      }
    }
    // Phase 7.3-A.9 part 3 hotfix: enc.mek は null になった (Personal でも撲滅)。
    //   enc.mekHkdfKey を使う。
    if (recoverySecret && enc.mekHkdfKey) {
      try {
        vault.encryptedRecovery = await encryptRecoveryWithMek(recoverySecret, enc.mekHkdfKey);
      } catch (e) {
        console.warn("[createVault personal] encryptedRecovery inject failed (non-fatal):", e?.message);
      }
    }
  }
  // 5. 署名鍵を import → サーバ register (Phase 6.7-3: Turnstile token 同送)
  // Phase 7.2-B: business mode は signing identity を K2 由来にする
  //   (= openSession 内の派生と一致させる、 さもないと register/write が別 pubkey で行われ
  //    その後 saveVault が 401 / not_a_member で失敗する)
  // Phase 7.3-A.9 part 3: business mode で raw K2 が不在の場合は enc.signingKey を直接使う
  //   (= encryptVaultBusiness 内で deriveSigningKey 済)
  // handle 化: business/personal とも enc.signingKey の SigningKey opaque handle を使う。
  let signingState;
  if (!enc.signingKey?.handle || typeof enc.signingKey.handle.ecdsa_sign !== "function")
    throw new Error("createVault: SigningKey handle 必須 (Rust)");
  signingState = {
    signingPrivateKey: enc.signingKey.handle,
    signingPublicKey: null,
    publicKeyRaw: enc.signingKey.publicKeyRaw,
    publicKeyJwk: enc.signingKey.publicKeyJwk ?? null,
  };
  await registerVault(signingState.publicKeyRaw, captchaToken);
  // 6. envelope を Arweave に書く (外側 AES-GCM 経由)
  // Phase 7.2-B/D hotfix (2026-06-05): business mode の招待コード経由 signup は
  //   writeEnvelope に inviteCode を渡す。 server が 未 member の場合に joinViaCode を
  //   先に実行して MEMBER_KEY 登録 + 通常 IP gate 適用に合流する。
  _cvWriteAttempted = true;
  const writeResult = await writeEnvelope(
    enc.envelope, enc.outerKeyBytes, enc.appNameTag, signingState,
    {
      tier: "free",  // 増分1: businessK2 廃止 (従来も常に null → "free")
      inviteCode: opts.inviteCode || null,  // business signup 経由のみ non-null
    },
  );
  _cvWritten = true;
  // 7. localStorage メタ (Phase 7.0w-AR: vault-id 廃止 → outerKey 直接保存)
  const publicKeyHash = await hashPublicKey(signingState.publicKeyRaw);
  writeMeta({
    appNameTag: enc.appNameTag,
    credIdHash,
    credentialId: b64uEncode(credentialId),
    publicKeyHash,
    latestTxId: writeResult.txid,
  });
  // 8. セッション
  // Phase 7.3-A.7b/d: business / personal どちらも mekHkdfKey を session に保管。
  //   business: K1+K2 から derive、 personal: encryptVault が返した mekHkdfKey を流用。
  let _mekHkdfKey = null;
  if (enc.mekHkdfKey) {
    // 増分1: business/personal/admin 共通 — enc.mekHkdfKey をそのまま使う (K2 handle 由来)
    _mekHkdfKey = enc.mekHkdfKey;
  }
  await openSession({
    vault, mekKey: enc.mekKey,  // Phase 7.3-A.3 (Stage 2: 生 mek は渡さない)
    mekHkdfKey: _mekHkdfKey,                  // Phase 7.3-A.7b/d
    k2Handle: enc.k2Handle ?? null,   // 増分1: K2 は handle のみ
    signingKey: enc.signingKey ?? null,
    outerKeyBytes: enc.outerKeyBytes,
    appNameTag: enc.appNameTag,
    recoveryMaterial,
    recoverySecret,    // Phase 7.0w-AP: 文字列も session に保持
    credIdHash, credentialId,
    latestTxId: writeResult.txid,
    lastEnvelope: enc.envelope,
    // Phase2: Rust 経路は EmpPrivKey handle (privHandle)、 WebCrypto fallback のみ privKey(CryptoKey)。
    empPrivKey: mode === "business" ? (enc.empKeypair?.privKey ?? null) : null,
    empPrivHandle: mode === "business" ? (enc.empKeypair?.privHandle ?? null) : null,

    k1Version: mode === "business" ? 1 : null,
  });

  // iOS autofill: サインアップ直後に secret.bin を用意 (userHandle = v7 user.id)。
  provisionIosAutofill({ prfOutput, userHandle: userId, credIdHash });
  // Android TWA autofill: 作成直後の Vault を直行キャッシュに登録。
  provisionAndroidAutofill({ credentialId, userHandle: userId });
  registerIosAutofillIdentities(vault);

  // Phase 7.2-B v2: business mode signup 完了後、 emp_pubkey を server に登録
  // (= status="pending_k1" として記録、 admin が次回ログイン時に enc_K1 を配布)
  if (mode === "business" && enc.empKeypair?.pubKeyJwk) {
    try {
      await _registerEmpPubkeyV2(enc.empKeypair.pubKeyJwk, signingState);
      console.log("[createVault] emp_pubkey registered with server (status: pending_k1)");
    } catch (e) {
      console.error("[createVault] register-pubkey failed:", e?.message);
      // 致命的ではない — 後で再登録可能
    }
  }
  // Secret Scanning: Recovery 文字列の照合 index を登録 (漏洩検出時のユーザ特定用)。
  await _registerRecoveryHash(recoverySecret, null, signingState);

  // 素早い解錠: 作った直後にも、 この端末で一度だけ提案する (Recovery の画面を確かめたあと)。 必要な 2 つの値は
  //   背景で作り、 提案に答えるまで (最長 10 分) だけ持つ。
  _prfHandedOff = true;
  _quCreateHold = _quHoldAfterCreate({
    password, userId, prfOutput, credentialId, credIdHash, uv: _createUv, envelope: enc.envelope,
  });

  return { vault, latestTxId: writeResult.txid, recoverySecret };
  } catch (e) {
    if (!_cvWritten && !(_cvWriteAttempted && _isIndefiniteWriteError(e))) await _signalOrphanPasskey(e, credentialId);
    throw e;
  } finally {
    if (!_prfHandedOff) _wipePrf(prfOutput);
  }
}


// ===========================================================================
// envelope v7 増分2 — hwkey モード (YubiKey 専用) の作成・解錠
// ===========================================================================

/**
 * YubiKey 専用モードの vault を新規作成する。Master も Recovery も持たず、
 * 登録した YubiKey (>=2 本) のみで 1-of-N 解錠する。
 *
 * @param {number} keyCount         登録する YubiKey 本数 (>=2)
 * @param {string} userDisplayName  Passkey の表示名
 * @param {string|null} captchaToken
 * @param {object} [opts]  onBeforeKey?(i,total): 各 YubiKey 登録の直前に呼ぶ
 *                          (UI が「i 本目の YubiKey を挿してください」を出す用)
 * @returns {Promise<{vault, latestTxId}>}
 */
export async function createHwkeyVault(keyCount, userDisplayName, captchaToken = null, opts = {}) {
  assertRustCryptoUsable();  // Stage 2 Phase C: WASM 不在なら WebAuthn 前に止める (同期、 await なし)
  if (!Number.isInteger(keyCount) || keyCount < 2)
    throw new Error("createHwkeyVault: YubiKey は 2 本以上必要です");

  // 1. N 本の YubiKey を登録 (各 createPasskey = WebAuthn ceremony、UV 必須)。
  //    各鍵に固有のランダム keyslot 所在タグを割り当て、user.id に焼く。
  const regs = [];  // { credentialId, prfOutput, credIdHash, keyslotTag, name }
  try {   // 各鍵の PRF は、 作り終えたら (失敗でも) 最後に消す
  // 鍵の名前は userDisplayName ではなく _hwkeyKeyName (ドライブ作成日時 + 通し番号)。
  const createdAt = new Date();
  for (let i = 0; i < keyCount; i++) {
    if (typeof opts.onBeforeKey === "function") await opts.onBeforeKey(i, keyCount);
    const keyslotTag = randomAppNameTag();
    const userId = encodeUserIdHwkey(keyslotTag);
    const name = _hwkeyKeyName(createdAt, i + 1);
    const { credentialId, prfOutput, store } = await createPasskey(userId, name, {
      requireResidentKey: true,
      userVerification: "required", // hwkey: PIN 必須 (UV あり PRF に統一、 2026-06-28。 仕様書 §10 の 4)
      followupTransports: ["usb", "nfc", "ble"],   // PRF follow-up get を YubiKey 直行に
      securityKey: true,               // iOS 殻では native registration に回す
      onFollowup: opts.onTouchAgain,   // 2 回目の確認の前に画面へ案内を出す
    });
    const credIdHash = await credentialIdToHash(credentialId);
    regs.push({ credentialId, prfOutput, credIdHash, keyslotTag, name, store });
  }

  // 2. hwkey envelope を暗号化
  const vault = emptyVault("personal", null);
  vault.mode = "hwkey";
  vault.credentials = regs.map((r) => ({
    credIdHash: r.credIdHash, name: r.name, addedAt: createdAt.toISOString(),
    ...(r.store ? { store: r.store } : {}),
  }));
  const enc = await encryptVaultHwkey(
    vault,
    regs.map((r) => r.prfOutput),
    regs.map((r) => r.credIdHash),
  );

  // 3. 署名鍵 (MEK handle 由来) → サーバ register。 enc.signingKey は SigningKey handle。
  if (!enc.signingKey?.handle || typeof enc.signingKey.handle.ecdsa_sign !== "function")
    throw new Error("createHwkeyVault: SigningKey handle 必須 (Rust)");
  const signingState = {
    signingPrivateKey: enc.signingKey.handle,
    signingPublicKey: null,
    publicKeyRaw: enc.signingKey.publicKeyRaw,
    publicKeyJwk: enc.signingKey.publicKeyJwk ?? null,
  };
  await registerVault(signingState.publicKeyRaw, captchaToken);

  // 4. vault 本体 blob を Arweave に書く (外層 AES-GCM 経由)
  const writeResult = await writeEnvelope(
    enc.envelope, enc.outerKeyBytes, enc.appNameTag, signingState, { tier: "free" },
  );

  // 5. 各 YubiKey の keyslot blob を書く (write-once、GraphQL で発見される)
  for (const r of regs) {
    const ksBlob = await encodeKeyslot(r.prfOutput, enc.appNameTag, enc.outerKeyBytes);
    await writeKeyslot(ksBlob, r.keyslotTag, signingState);
  }

  // 6. localStorage meta — この端末で最初に登録した鍵を current 扱い
  const thisCred = regs[0];
  const publicKeyHash = await hashPublicKey(signingState.publicKeyRaw);
  writeMeta({
    appNameTag: enc.appNameTag,
    mode: "hwkey",
    credIdHash: thisCred.credIdHash,
    credentialId: b64uEncode(thisCred.credentialId),
    publicKeyHash,
    latestTxId: writeResult.txid,
  });

  // 7. セッション
  await openSession({
    vault, mekKey: enc.mekKey, mekHkdfKey: enc.mekHkdfKey ?? null,
    signingKey: enc.signingKey ?? null,  // handle 化: openSession が SigningKey handle を使う (mek=null 対応)
    outerKeyBytes: enc.outerKeyBytes, appNameTag: enc.appNameTag,
    recoveryMaterial: null, recoverySecret: null,
    credIdHash: thisCred.credIdHash, credentialId: thisCred.credentialId,
    latestTxId: writeResult.txid, lastEnvelope: enc.envelope,
    signingKey: enc.signingKey ?? null,
  });
  return { vault, latestTxId: writeResult.txid };
  } finally {
    for (const r of regs) _wipePrf(r.prfOutput);
  }
}

/**
 * hwkey モードの vault を YubiKey 1 本で解錠する (§7.3、1-of-N)。
 *   YubiKey → user.id (keyslot 所在タグ) → keyslot blob → outer 鍵 + vault 所在
 *   → vault 本体 → decryptVaultHwkey。Master も Recovery も localStorage も不要。
 * @param {object} [options]  forcePicker: ピッカー強制
 * @returns {Promise<{vault, latestTxId, path:"K"}>}
 */
// envelope v7 増分2: hwkey 用の堅牢な YubiKey 認証。
//   picker (allowCredentials 空) の get() は一部ブラウザ/YubiKey で PRF 拡張の
//   結果を返さない ("PRF extension required but not returned")。 その場合は
//   1 回目で確定した credentialId を使い specific allowCredentials で 2 回目の
//   get() を行って PRF を取得する。 specific get の PRF は createPasskey の
//   follow-up get と同経路で確実に返る (= 同一端末解錠が動いている実績)。
//   返り値: { credentialId, prfOutput, userHandle }
async function _authenticateHwkey({ forcePicker = false, credentialIdHint = null, onFollowup = null } = {}) {
  // 1 回目: credentialId / userHandle を取得 (PRF は picker get では返らないことがある)。
  const first = await authenticateWithPasskey(credentialIdHint, {
    forcePicker, prfOptional: true,
    // hwkey は必ず YubiKey。 transports を渡すと Safari がプラットフォーム
    //   認証器を探さず YubiKey に直行する (= 「資格情報が見つかりません」回避)。
    transports: ["usb", "nfc", "ble"],
    // PRF は UV 有無で値が変わる。 2026-06-28 から全経路を UV あり (PIN 必須) に統一
    //   (UV なしでは credProtect で鍵を列挙できなかった)。 Mac Safari だけは UV を省くので別の値になる。
    userVerification: "required",
  });
  let { credentialId, prfOutput, userHandle } = first;
  console.log("[_authenticateHwkey] 1st get:",
    "credIdLen=" + (credentialId ? credentialId.length : 0),
    "prf=" + !!prfOutput,
    "uhLen=" + (userHandle ? userHandle.length : 0),
    "isHwkey=" + (userHandle ? isUserIdHwkey(userHandle) : false));
  // 選んだ資格情報が hwkey 形式 (= YubiKey モードのドライブの鍵) でなければ即中断。
  //   同期パスキー (他ドライブの platform passkey) を選んでしまった場合に該当。
  if (!userHandle || !isUserIdHwkey(userHandle)) {
    _wipePrf(prfOutput);
    const er = new Error("選択された鍵は YubiKey モードのドライブのものではありません");
    er.code = "hwkey_wrong_passkey_type";
    throw er;
  }
  // 2 回目: PRF が無ければ、 確定した credentialId を名指しして PRF を取得する。
  //   hints は使わない (specific get がブラウザで picker 化されることがあるため)。
  //   transports でブラウザを YubiKey に直行させる。
  if (!prfOutput) {
    if (!credentialId || !credentialId.length) {
      const er = new Error("hwkey: 1 回目の get で credentialId を取得できませんでした");
      er.code = "hwkey_no_credential_id";
      throw er;
    }
    console.log("[_authenticateHwkey] PRF 未返却 — credentialId 名指しで 2 回目の get()");
    if (typeof onFollowup === "function") onFollowup();
    let second;
    try {
      second = await authenticateWithPasskey(credentialId, { transports: ["usb", "nfc", "ble"], userVerification: "required" });
    } catch (e) {
      console.warn("[_authenticateHwkey] 2nd get failed:", e?.name, e?.message);
      const er = new Error("YubiKey から PRF を取得できませんでした (" + (e?.name || "error") + ": " + (e?.message || e) + ")");
      er.code = "hwkey_prf_get_failed";
      er.original = e;
      throw er;
    }
    console.log("[_authenticateHwkey] 2nd get: prf=" + !!second.prfOutput);
    try { _assertSameCredential(credentialId, second.credentialId); } catch (e) { _wipePrf(second.prfOutput); throw e; }
    prfOutput = second.prfOutput;
  }
  if (!prfOutput) throw _prfUnsupportedError("PRF extension required but not returned");
  return { credentialId, prfOutput, userHandle };
}

// envelope v7 増分2: hwkey 認証を「1 回の WebAuthn get() だけ」行うラッパー。
//   Safari は WebAuthn get() ごとに新しいユーザー操作 (transient activation) を
//   要求するため、 2 段 get を 1 関数内で連続実行できない。 そこで「1 回 get
//   するだけ」の関数に分け、 UI 側が 2 回のクリックに分けて呼べるようにする。
//   返り値: { credentialId, prfOutput (null のことあり), userHandle }
export async function hwkeyAuthenticate({ forcePicker = false, credentialIdHint = null, transports = null, hints = null } = {}) {
  assertRustCryptoUsable();  // Stage 2 Phase C: WASM 不在なら WebAuthn 前に止める (同期、 await なし)
  const r = await authenticateWithPasskey(credentialIdHint, {
    forcePicker,
    prfOptional: true,
    // hwkey の PRF は UV 有無で値が変わる。 経路ごとに UV の有無が食い違わないよう、
    //   UV あり (PIN 必須) に統一する (2026-06-28。 仕様書 §10 の 4)。
    userVerification: "required",
    // Phase 7.5R revert (Phase 7.5T): hints: ["security-key"] を一度追加したが、
    //   user 報告で Android Chrome の挙動を変えてしまった可能性あり (= 「Passkey 選択」
    //   UI に遷移せず CredentialManager unknown error)。 hints 無しが元々動いていた
    //   とのことなので元に戻す。 hints は WebAuthn L3 の新機能で実装差が激しく、
    //   慎重に扱う必要あり。 必要なら個別ブラウザ向けに conditional 化する。
    ...(Array.isArray(transports) && transports.length ? { transports } : {}),
    ...(Array.isArray(hints) && hints.length ? { hints } : {}),
  });
  // picker get (= 候補から選ぶ) のときだけ hwkey 形式を検証する。
  //   specific get では userHandle が返らないことがあるため検証しない。
  if (forcePicker && !credentialIdHint) {
    if (!r.userHandle || !isUserIdHwkey(r.userHandle)) {
      _wipePrf(r.prfOutput);
      const er = new Error("選択された鍵は YubiKey モードのドライブのものではありません");
      er.code = "hwkey_wrong_passkey_type";
      throw er;
    }
  }
  console.log("[hwkeyAuthenticate] credIdLen=" + (r.credentialId ? r.credentialId.length : 0) +
    " prf=" + !!r.prfOutput + " uhLen=" + (r.userHandle ? r.userHandle.length : 0));
  return r;
}

// envelope v7 増分2: 解錠用の hwkey 認証。 localStorage meta に credentialId が
//   あれば (= この端末で登録済み) それを名指しした specific get を行い、
//   ブラウザのパスキー一覧 (picker) を出さず YubiKey に直行する。 meta が
//   無ければ (新端末) picker get。 名指しが失敗したら picker に fallback
//   (= 別の登録済み YubiKey を挿した場合などに対応)。
//   返り値: { credentialId, prfOutput, userHandle }
// Phase 7.5Z: hwkey 端末追加コードの encode/decode。
//   既存端末 (iPhone Safari / Mac Chrome 等) で credentialId + keyslotTag を
//   コード化し、 新端末 (Android Chrome) の localStorage meta に注入する用。
//   Android Chrome は picker get (allowCredentials=[]) で security key の
//   discoverable credentials を列挙できない CTAP2 実装欠落バグがあるため、
//   credentialId を事前に渡せば specific get で picker をスキップして解錠できる。
//
//   コード形式: "AP1-<b64u credentialId>-<b64u tagName>-<b64u tagValue>"
//     - AP1 = Arpass Passkey 端末追加コード v1 (prefix で形式検証)
//     - credentialId: 任意長 b64u
//     - tagName / tagValue: 短い b64u 文字列
//   ZK 影響なし: credentialId は元から WebAuthn 公開、 tag は元から Arweave 公開。
//   PRF / 暗号鍵 / Recovery は一切含まない (= 漏洩しても vault は守られる)。
export function encodeDeviceAddCode({ credentialId, keyslotTag }) {
  if (!(credentialId instanceof Uint8Array) || credentialId.length === 0)
    throw new Error("encodeDeviceAddCode: credentialId が不正");
  if (!keyslotTag?.name || !keyslotTag?.value)
    throw new Error("encodeDeviceAddCode: keyslotTag が不正");
  // Phase 7.5ZB: separator を b64u 外文字 (= ドット) に変更。
  //   旧 "AP1-...-..." は credentialId / keyslotTag の b64u 内 ハイフンと
  //   衝突して split が破綻していた (= iPhone で credentialId.b64u に "-"
  //   が含まれる確率分だけ失敗する flaky bug)。 ドット は b64u に含まれない
  //   ため確実に分離できる。
  return "AP1." + b64uEncode(credentialId) +
    "." + keyslotTag.name + "." + keyslotTag.value;
}

export function decodeDeviceAddCode(code) {
  if (typeof code !== "string") throw new Error("decodeDeviceAddCode: 文字列必須");
  const trimmed = code.trim();
  // Phase 7.5ZB: ドット separator (= 現行) を優先、 旧 ハイフン形式は対応外
  //   (= 旧形式は b64u ハイフン衝突で flaky だったため compat 維持不要)
  if (!trimmed.startsWith("AP1."))
    throw new Error("コード形式が違います (AP1. で始まる必要があります)");
  const parts = trimmed.slice(4).split(".");
  if (parts.length !== 3)
    throw new Error("コード形式が違います (要素数不一致: " + parts.length + ")");
  const [credB64u, tagName, tagValue] = parts;
  if (!credB64u || !tagName || !tagValue)
    throw new Error("コードの一部が空です");
  let credentialId;
  try { credentialId = b64uDecode(credB64u); }
  catch { throw new Error("credentialId の decode に失敗"); }
  if (credentialId.length === 0)
    throw new Error("credentialId が空");
  return { credentialId, keyslotTag: { name: tagName, value: tagValue } };
}

// Phase 7.5Y: Android Chrome 検知 (= picker mode + PRF で NotReadableError 回避用)
function _isAndroidChrome() {
  try {
    const ua = (typeof navigator !== "undefined" && navigator.userAgent) || "";
    return /Android/i.test(ua) && !/Firefox|FxiOS/i.test(ua);
  } catch { return false; }
}

export async function hwkeyAuthenticateForUnlock(opts = {}) {
  assertRustCryptoUsable();  // Stage 2 Phase C: WASM 不在なら WebAuthn 前に止める (同期、 await なし)
  // iOS 本番アプリ内: WKWebView は YubiKey(security key) WebAuthn 不可 →
  //   native assertion(ASAuthorizationSecurityKey+PRF)で {credentialId,prfOutput,userHandle} を取得。
  //   (UI は本関数 → unlockWithHwkeyAuthed を呼ぶ。helper は同ファイル下部で定義済=実行時には初期化済)
  // forcePicker(「別の端末で開く」導線)は meta を無視し discoverable(一覧表示)に強制する
  //   (別端末の YubiKey ではローカル credId は無関係/古く、specific だと一覧が出ず誤選択→hang)。
  //   ただし Android Chrome は discoverable+PRF が不安定(NFC選択後 PIN に進まない)なので、
  //   meta があれば従来どおり specific get を維持(失敗時は picker フォールバック)。
  const _forcePicker = opts.forcePicker === true;
  if (_hasNativeHwkey()) {
    let hint = null;
    if (!_forcePicker) { try { const m = readMeta(); if (m && m.mode === "hwkey" && m.credentialId) hint = m.credentialId; } catch (_) {} }
    console.log("[hwkeyAuthForUnlock] iOS native assertion 経路 hint=" + (hint ? "あり(specific)" : "なし(discoverable)") + " forcePicker=" + _forcePicker);
    const nr = await nativeHwkeyAssert(hint ? [hint] : null);
    if (!hint) nr.viaPicker = true;
    return nr;
  }
  let hint = null;
  try {
    const meta = readMeta();
    // forcePicker(「別の端末で開く」)は全環境で discoverable(一覧表示)。Android も一覧を出す
    //   (※Android の一覧は Credential Manager=Google パスワードマネージャで、そこから YubiKey に
    //     到達できるかは端末依存。到達不可なら「端末追加コード」で specific get に切替える)。
    if (!_forcePicker && meta && meta.mode === "hwkey" && meta.credentialId) {
      hint = b64uDecode(meta.credentialId);
    }
  } catch (e) {
    console.warn("[hwkeyAuthForUnlock] meta 読み取り失敗 — picker:", e?.message);
  }
  if (hint) {
    try {
      console.log("[hwkeyAuthForUnlock] meta credentialId あり — specific get (一覧なし)");
      return await hwkeyAuthenticate({
        credentialIdHint: hint,
        transports: ["usb", "nfc", "ble"],
      });
    } catch (e) {
      console.error("[hwkeyAuthForUnlock] specific get FAILED — picker に fallback:",
        "name=" + e?.name, "message=" + e?.message,
        "credIdLen=" + (hint?.length || 0));
    }
  }

  // Phase 7.5Y: Android Chrome は picker mode (allowCredentials=[]) + PRF 拡張で
  //   NotReadableError "An unknown error occurred while talking to the credential
  //   manager" を出す既知バグ。 2-tap に分けて回避する:
  //     Tap 1: PRF 拡張なしの picker get → credentialId + userHandle を発見
  //     Tap 2: specific get + PRF → PRF を取得して解錠
  //   Mac Chrome / iPhone Safari は picker + PRF で問題ないので、 1-tap 維持。
  // Android 2-tap 特例は撤去。UV=required の単一 discover(+PRF) に全環境統一(PM 起動1回)。
  console.log("[hwkeyAuthForUnlock] picker get (1-tap)");
  const pr = await hwkeyAuthenticate({ forcePicker: true });
  pr.viaPicker = true;  // 開けなければ app 側が hwkeyReauthNamed で名指し再取得する
  return pr;
}

// 一覧 (discoverable) で選んだ鍵を名指しして PRF を取り直す。 YubiKey に同じサイトの鍵が
//   複数あると、 認証器は新しい順に返し、 Android は先頭 (最新) 以外の鍵に正しい PRF を
//   付けない (= 同じ YubiKey の古いドライブが開けない)。 名指しすればその鍵が先頭になる
//   (2026-11-01)。 返り値: { credentialId, prfOutput, userHandle } (userHandle は一覧時のもの)。
export async function hwkeyReauthNamed({ credentialId, userHandle }) {
  if (!(credentialId instanceof Uint8Array) || !credentialId.length)
    throw new Error("hwkeyReauthNamed: credentialId が必要");
  console.log("[hwkeyReauthNamed] 選んだ鍵を名指しして PRF を取り直す");
  const r = _hasNativeHwkey()
    ? await nativeHwkeyAssert([b64uEncode(credentialId)])
    : await hwkeyAuthenticate({ credentialIdHint: credentialId, transports: ["usb", "nfc", "ble"] });
  try { _assertSameCredential(credentialId, r.credentialId); } catch (e) { _wipePrf(r.prfOutput); throw e; }
  return { credentialId, prfOutput: r.prfOutput, userHandle: userHandle || r.userHandle };
}

// envelope v7 増分2: 認証済みの { credentialId, prfOutput, userHandle } から
//   keyslot 発見 → vault 取得 → 復号 → meta/session を行う (WebAuthn は呼ばない)。
// デバッグ用: バイト列の SHA-256 先頭 8 hex (= 端末間で PRF 等を比較するため。
//   一方向ハッシュなので元の秘密は復元不能)。
async function _dbgHash(bytes) {
  try {
    if (!(bytes instanceof Uint8Array)) return "n/a";
    const h = await crypto.subtle.digest("SHA-256", bytes);
    return [...new Uint8Array(h).slice(0, 4)].map((b) => b.toString(16).padStart(2, "0")).join("");
  } catch { return "?"; }
}

// envelope v7 増分2: 作成直後の Arweave blob は read 用ゲートウェイへの伝播に
//   時間がかかり、 一時的に 404 / 5xx (572 含む) になる。 「未反映」系エラーのみ
//   バックオフ付きで再試行する (合計 ~60s)。 復号失敗など他のエラーは即 throw。
async function _retryArweaveFetch(fn, label) {
  // Phase 7.5O: 最初の retry を 1s に短縮 (= upload.ardrive.io が即返する fresh write を素早く捕まえる)
  const delays = [0, 1000, 2000, 4000, 8000, 12000, 16000, 18000];  // 合計 ~61s
  let lastErr;
  for (let i = 0; i < delays.length; i++) {
    if (delays[i]) {
      console.log("[hwkeyUnlock] " + label + ": Arweave 反映待ち — " +
        Math.round(delays[i] / 1000) + "s 後に再試行 (" + i + "/" + (delays.length - 1) + ")");
      await new Promise((res) => setTimeout(res, delays[i]));
    }
    try {
      return await fn();
    } catch (e) {
      lastErr = e;
      const msg = String(e && e.message ? e.message : e);
      if (!/not available|not found|HTTP 404|HTTP 5\d\d/i.test(msg)) throw e;
      console.warn("[hwkeyUnlock] " + label + " 取得 試行 " + (i + 1) + " 未反映:", msg);
    }
  }
  throw lastErr;
}

// 渡された prfOutput は、 解錠が終わったら (成功でも失敗でも) 0 で消す。 呼び出し側 (app-main の YubiKey の解錠、
//   unlockWithHwkey) は、 失敗したときに credentialId / userHandle だけで取り直す (prfOutput はもう使わない)。
export async function unlockWithHwkeyAuthed(auth) {
  try {
    return await _unlockWithHwkeyAuthed(auth);
  } finally {
    _wipePrf(auth?.prfOutput);
  }
}
async function _unlockWithHwkeyAuthed({ credentialId, prfOutput, userHandle, __onPhase }) {
  assertRustCryptoUsable();  // Stage 2 Phase C: WASM 不在なら WebAuthn 前に止める (同期、 await なし)
  if (!prfOutput)
    throw _prfUnsupportedError("PRF extension required but not returned");
  if (!userHandle || !isUserIdHwkey(userHandle))
    throw new Error("この Passkey は YubiKey モード (hwkey) の形式ではありません");

  // Phase 7.5P: 細粒度 progress callback (app-main.js から渡る)
  const _phase = typeof __onPhase === "function" ? __onPhase : () => {};

  console.log("[hwkeyUnlock] start; prfHash=" + (await _dbgHash(prfOutput)) +
    " prfLen=" + prfOutput.length + " credIdLen=" + (credentialId ? credentialId.length : 0));

  // user.id (= hwkey 形式) から keyslot 所在タグを取り出す
  const { keyslotTag } = decodeUserIdHwkey(userHandle);
  console.log("[hwkeyUnlock] keyslotTag name=" + keyslotTag.name + " value=" + keyslotTag.value);

  // keyslot blob の所在を発見 → 取得 → この YubiKey の PRF で復号。
  // Phase 7.5N: まず server KV 索引 (= 即時、 lag なし) を引く。 無ければ
  // 公開 GraphQL で fallback (= 古い keyslot や KV 索引欠落の救済)。
  _phase("phase_lookup_keyslot");
  const _tKsLookup = performance.now();
  let ksTxid = await lookupKeyslotTxid(keyslotTag);
  if (ksTxid) {
    console.log("[hwkeyUnlock] lookupKeyslotTxid (server KV) -> " + ksTxid +
      " in " + Math.round(performance.now() - _tKsLookup) + "ms");
  } else {
    console.log("[hwkeyUnlock] lookupKeyslotTxid returned null after " +
      Math.round(performance.now() - _tKsLookup) + "ms — fallback GraphQL");
    ksTxid = await findLatestVaultTx(keyslotTag);
    console.log("[hwkeyUnlock] findLatestVaultTx(keyslot GraphQL fallback) -> " + ksTxid +
      " in " + Math.round(performance.now() - _tKsLookup) + "ms");
  }
  if (!ksTxid) {
    const er = new Error("keyslot が Arweave 上に見つかりません");
    er.code = "hwkey_keyslot_not_found";
    throw er;
  }
  let ksBlob;
  _phase("phase_fetch_keyslot");
  const _tKsFetch = performance.now();
  try {
    ksBlob = await _retryArweaveFetch(() => fetchKeyslotBlob(ksTxid), "keyslot");
    console.log("[hwkeyUnlock] fetchKeyslotBlob took " + Math.round(performance.now() - _tKsFetch) + "ms");
  } catch (e) {
    console.error("[hwkeyUnlock] keyslot blob 取得失敗 (未反映):", e?.message || e);
    const er = new Error("keyslot がまだ Arweave に反映されていません");
    er.code = "hwkey_not_propagated";
    er.original = e;
    throw er;
  }
  console.log("[hwkeyUnlock] keyslot blob fetched; len=" + (ksBlob ? ksBlob.length : 0));

  let appNameTag, outerKey;
  try {
    ({ appNameTag, outerKey } = await decodeKeyslot(prfOutput, ksBlob));
  } catch (e) {
    console.error("[hwkeyUnlock] decodeKeyslot FAILED:", e?.name, e?.message);
    const er = new Error("keyslot の復号に失敗 — この YubiKey の PRF が keyslot と一致しません");
    er.code = "hwkey_keyslot_decrypt_failed";
    er.original = e;
    throw er;
  }
  console.log("[hwkeyUnlock] decodeKeyslot OK; appNameTag.value=" + appNameTag.value);

  // vault 本体を取得 → 外層復号 → hwkey 復号
  const credIdHash = await credentialIdToHash(credentialId);
  _phase("phase_resolve_vault");
  const _tVaultLookup = performance.now();
  const txid = await resolveLatestTxIdForUnlock({ appNameTag });
  console.log("[hwkeyUnlock] resolveLatestTxIdForUnlock -> " + txid +
    " in " + Math.round(performance.now() - _tVaultLookup) + "ms");
  if (!txid) {
    const er = new Error("Vault が Arweave 上に見つかりません (まだ書き込みなし？)");
    er.code = "hwkey_vault_not_found";
    throw er;
  }
  let envelope;
  _phase("phase_fetch_vault");
  const _tEnvFetch = performance.now();
  try {
    ({ envelope } = await _retryArweaveFetch(() => fetchEnvelope(txid, outerKey), "envelope"));
    console.log("[hwkeyUnlock] fetchEnvelope took " + Math.round(performance.now() - _tEnvFetch) + "ms");
  } catch (e) {
    const msg = String(e && e.message ? e.message : e);
    if (/not available|not found|HTTP 404|HTTP 5\d\d/i.test(msg)) {
      console.error("[hwkeyUnlock] envelope 未反映:", msg);
      const er = new Error("Vault がまだ Arweave に反映されていません");
      er.code = "hwkey_not_propagated";
      er.original = e;
      throw er;
    }
    console.error("[hwkeyUnlock] outer decrypt failed:", msg);
    const oErr = new Error("unlock_outer_failed_v7");
    oErr.code = "unlock_outer_failed_v7";
    oErr.original = e;
    throw oErr;
  }
  console.log("[hwkeyUnlock] fetchEnvelope OK; m=" + (envelope ? envelope.m : "?") +
    " k.len=" + (envelope && envelope.k ? envelope.k.length : 0));

  let r;
  _phase("phase_decrypt");
  try {
    r = await decryptVaultHwkey(envelope, prfOutput, credIdHash);
  } catch (e) {
    console.error("[hwkeyUnlock] decryptVaultHwkey FAILED:", e?.name, e?.message);
    const er = new Error("vault の復号に失敗しました");
    er.code = "hwkey_vault_decrypt_failed";
    er.original = e;
    throw er;
  }
  console.log("[hwkeyUnlock] decryptVaultHwkey OK");

  // meta / session
  // 2026-11-21: 開いたドライブが、 選ばれている記録のドライブと違えば、 そのドライブの記録へ切り替えてから書く
  _routeUnlockToDriveProfile(await _openedDrive(appNameTag?.value, r.signingKey, r.vault), r.vault, "hwkey");
  writeMeta({
    appNameTag,
    mode: "hwkey",
    credIdHash,
    credentialId: b64uEncode(credentialId),
    latestTxId: txid,
  });
  await openSession({
    vault: r.vault, mekKey: r.mekKey, mekHkdfKey: r.mekHkdfKey ?? null,
    outerKeyBytes: outerKey, appNameTag,
    recoveryMaterial: null, recoverySecret: null,
    credIdHash, credentialId,
    latestTxId: txid, lastEnvelope: envelope,
    signingKey: r.signingKey ?? null,
  });
  console.log("[hwkeyUnlock] openSession OK — unlocked");

  // iOS autofill: hwkey secret を Keychain(Face ID) へ + entries を identity store へ。
  provisionIosAutofillHwkey({ prfOutput, userHandle, credIdHash });
  // Android TWA autofill: 最後に解錠した Vault として直行キャッシュを上書き。
  provisionAndroidAutofill({ credentialId, userHandle });
  registerIosAutofillIdentities(r.vault);

  return { vault: r.vault, latestTxId: txid, path: "K" };
}

// ── iOS 殻: native YubiKey assertion 経由 (WKWebView は security key WebAuthn 不可) ──
//   本体アプリの HwkeyBridge が ASAuthorizationSecurityKey+PRF を実行し、結果を
//   window.__arpassHwkeyResolve(reqId, {credentialId,prfOutput,userHandle}) で返す。
function _hasNativeHwkey() {
  try { return !!globalThis.webkit?.messageHandlers?.arpassHwkey; } catch { return false; }
}
const _hwkeyResolvers = new Map();
function _ensureHwkeyResolveHook() {
  if (globalThis.__arpassHwkeyResolve) return;
  globalThis.__arpassHwkeyResolve = (reqId, result) => {
    const r = _hwkeyResolvers.get(reqId);
    if (!r) return;
    _hwkeyResolvers.delete(reqId);
    r(result);
  };
}
async function nativeHwkeyAssert(allowCredentials = null) {
  _ensureHwkeyResolveHook();
  const reqId = (globalThis.crypto?.randomUUID?.() ) || String(Date.now() + Math.random());
  const prfSalt = b64uEncode(PRF_SALT);
  const msg = { reqId, rpId: RP_ID, prfSalt };
  if (Array.isArray(allowCredentials) && allowCredentials.length) msg.allowCredentials = allowCredentials;
  const result = await new Promise((resolve, reject) => {
    _hwkeyResolvers.set(reqId, resolve);
    try {
      globalThis.webkit.messageHandlers.arpassHwkey.postMessage(msg);
    } catch (e) { _hwkeyResolvers.delete(reqId); reject(e); }
  });
  if (!result || result.error) throw new Error("native hwkey assert 失敗: " + (result?.error || "unknown"));
  return {
    credentialId: b64uDecode(result.credentialId),
    prfOutput: b64uDecode(result.prfOutput),
    userHandle: b64uDecode(result.userHandle),
  };
}
// iOS 殻: native YubiKey 登録 (WKWebView は security key create 不可)。戻り {credentialId, prfOutput}。
async function nativeHwkeyRegister(userIdBytes, displayName) {
  _ensureHwkeyResolveHook();
  const reqId = (globalThis.crypto?.randomUUID?.()) || String(Date.now() + Math.random());
  const prfSalt = b64uEncode(PRF_SALT);
  const msg = { action: "register", reqId, rpId: RP_ID, prfSalt,
                userId: b64uEncode(userIdBytes), displayName: displayName || "YubiKey" };
  const result = await new Promise((resolve, reject) => {
    _hwkeyResolvers.set(reqId, resolve);
    try { globalThis.webkit.messageHandlers.arpassHwkey.postMessage(msg); }
    catch (e) { _hwkeyResolvers.delete(reqId); reject(e); }
  });
  if (!result || result.error) throw new Error("native hwkey register 失敗: " + (result?.error || "unknown"));
  return { credentialId: b64uDecode(result.credentialId), prfOutput: b64uDecode(result.prfOutput) };
}

export async function unlockWithHwkey(options = {}) {
  assertRustCryptoUsable();  // Stage 2 Phase C: WASM 不在なら WebAuthn 前に止める (同期、 await なし)
  // iOS 本番アプリ内: WKWebView は YubiKey WebAuthn 不可 → native assertion で材料取得し
  //   既存の unlockWithHwkeyAuthed(WebAuthn を再呼出しない) で解錠を完了する。
  if (_hasNativeHwkey()) {
    console.log("[hwkeyUnlock] iOS native assertion 経路");
    const auth = await nativeHwkeyAssert();
    return unlockWithHwkeyAuthed(auth);
  }
  const meta = readMeta();
  const credIdHint = (!options.forcePicker && meta?.credentialId)
    ? b64uDecode(meta.credentialId) : null;
  // 同一端末解錠 (credIdHint あり) は specific get 1 回で PRF まで取得できる。
  //   新端末 (picker) で PRF が 1 回で取れない場合は _authenticateHwkey が
  //   2 段 get する — Safari では UI 側の 2 クリック方式 (hwkeyAuthenticate +
  //   unlockWithHwkeyAuthed) を使うこと。
  let auth;
  try {
    auth = await _authenticateHwkey({
      forcePicker: options.forcePicker || false,
      credentialIdHint: credIdHint,
    });
  } catch (e) {
    if (credIdHint) {
      auth = await _authenticateHwkey({ forcePicker: true });
    } else { throw e; }
  }
  return unlockWithHwkeyAuthed(auth);
}

// ============================================================================
// envelope v7 増分2: hwkey (YubiKey 専用) vault に YubiKey を 1 本追加する。
//   1. 既存の登録済み YubiKey で認証 → その keyslot blob から outerKey /
//      appNameTag を、 envelope.k[] から raw MEK を取り出す。
//      (session の mek は zeroize 済みのため、 wrapMekForPrf 用に再取得が必要。)
//   2. 新しい YubiKey を登録 (createPasskey、 resident + UV 必須)。
//   3. envelope.k[] に新鍵の PRF-wrap を追加し、 新鍵専用の keyslot blob を書く。
//   4. saveVault で envelope を永続化。
//   opts.onExistingKey() / opts.onNewKey() で UI 進捗・鍵差し替え確認を行う
//   (onNewKey が throw した場合はキャンセル扱いで何も変更しない)。
// ============================================================================
export async function addHwkeyDevice(userDisplayName, opts = {}) {
  if (!_session || _session.lastEnvelope?.m !== "hwkey")
    throw new Error("addHwkeyDevice: hwkey vault がロックされていません");
  if (!_session.signingState)
    throw new Error("addHwkeyDevice: signingState 不在");

  // --- 1. 既存の YubiKey で認証 → MEK / outerKey / appNameTag を取得 ---
  if (typeof opts.onExistingKey === "function") await opts.onExistingKey();
  let ex = await _authenticateHwkey({ forcePicker: true, onFollowup: opts.onTouchAgain });
  let _newPrf = null;   // 追加する鍵の PRF。 既存の鍵の PRF (ex.prfOutput) と一緒に、 最後に消す
  try {
  if (!ex.userHandle || !isUserIdHwkey(ex.userHandle))
    throw new Error("addHwkeyDevice: 選択された YubiKey は YubiKey モード形式ではありません");
  const exKeyslotTag = decodeUserIdHwkey(ex.userHandle).keyslotTag;
  // Phase 7.5N: server KV 索引で即時取得、 無ければ GraphQL fallback
  let exKsTxid = await lookupKeyslotTxid(exKeyslotTag);
  if (!exKsTxid) exKsTxid = await findLatestVaultTx(exKeyslotTag);
  if (!exKsTxid) throw new Error("addHwkeyDevice: 既存 YubiKey の keyslot が見つかりません");
  const exKsBlob = await fetchKeyslotBlob(exKsTxid);
  let appNameTag, outerKey;
  try {
    ({ appNameTag, outerKey } = await decodeKeyslot(ex.prfOutput, exKsBlob));
  } catch (e) {
    // 一覧で最新以外の鍵を選ぶと Android が別の鍵の PRF を渡す。 名指しで取り直して 1 回だけ再試行。
    console.warn("[addHwkeyDevice] decodeKeyslot 失敗 — 名指しで再取得:", e?.message);
    if (typeof opts.onTouchAgain === "function") opts.onTouchAgain();
    const _exOld = ex;
    ex = await hwkeyReauthNamed(ex);
    _wipePrf(_exOld.prfOutput);
    ({ appNameTag, outerKey } = await decodeKeyslot(ex.prfOutput, exKsBlob));
  }
  const exCredIdHash = await credentialIdToHash(ex.credentialId);
  const exDec = await decryptVaultHwkey(_session.lastEnvelope, ex.prfOutput, exCredIdHash);
  const mek = exDec.mekKey;   // MEK の MekKey handle (Stage 2: 生 mek は返らない)
  if (exDec.signingKey?.handle && typeof exDec.signingKey.handle.free === "function") {
    try { exDec.signingKey.handle.free(); } catch (_) {}
  }

  // 追加する鍵の名前: このドライブの最初の鍵の登録日時 (= ドライブ作成日時) + 次の番号。
  const _creds = Array.isArray(_session.vault?.credentials) ? _session.vault.credentials : [];
  const _firstAt = _creds.map((c) => Date.parse(c?.addedAt)).filter((t) => !isNaN(t)).sort((a, b) => a - b)[0];
  const newKeyName = _hwkeyKeyName(_firstAt ? new Date(_firstAt) : new Date(), _creds.length + 1);

  let newEnvelope, newCredIdHash, newStore = null;
  try {
    // --- 2. 新しい YubiKey を登録 ---
    if (typeof opts.onNewKey === "function") await opts.onNewKey();
    const newKeyslotTag = randomAppNameTag();
    const newUserId = encodeUserIdHwkey(newKeyslotTag);
    const { credentialId: newCredId, prfOutput: newPrf, store: _ns } = await createPasskey(
      newUserId, newKeyName,
      { requireResidentKey: true, userVerification: "required",
        followupTransports: ["usb", "nfc", "ble"], securityKey: true,
        onFollowup: opts.onTouchAgain },
    );
    _newPrf = newPrf;
    newStore = _ns || null;
    newCredIdHash = await credentialIdToHash(newCredId);

    // --- 3. envelope.k[] に追加 + 新鍵の keyslot blob を書く ---
    newEnvelope = await addHwkey(_session.lastEnvelope, mek, newPrf, newCredIdHash);
    const ksBlob = await encodeKeyslot(newPrf, appNameTag, outerKey);
    await writeKeyslot(ksBlob, newKeyslotTag, _session.signingState);
  } finally {
    // 秘密は必ず破棄 (キャンセル時も)。
    if (mek && typeof mek.free === "function") { try { mek.free(); } catch (_) {} }
    if (outerKey instanceof Uint8Array) outerKey.fill(0);
  }

  // --- 4. session 更新 + 保存 (try が throw した場合はここに到達しない) ---
  _session.lastEnvelope = newEnvelope;
  const vault = _session.vault;
  if (!Array.isArray(vault.credentials)) vault.credentials = [];
  vault.credentials.push({
    credIdHash: newCredIdHash,
    name: newKeyName,
    addedAt: new Date().toISOString(),
    ...(newStore ? { store: newStore } : {}),
  });
  await saveVault(vault);
  return { credentials: vault.credentials.slice() };
  } finally {
    _wipePrf(ex?.prfOutput, _newPrf);
  }
}

// ---------------------------------------------------------------------------
// Unlock paths
// ---------------------------------------------------------------------------

/**
 * Path AB: Master + Passkey (日常 unlock、最速)
 *
 * @param {string} password
 * @param {object} [options]
 *   forcePicker: 強制的にピッカーを開く (UI の「🔄 別の Passkey を選ぶ」用)
 */
export async function unlockWithPasswordAndPasskey(password, options = {}) {
  assertRustCryptoUsable();  // Stage 2 Phase C: WASM 不在なら WebAuthn 前に止める (同期、 await なし)
  let meta = readMeta();
  // envelope v7 (Master-wrap): outer 鍵は localStorage に保存しない。常に WebAuthn
  //   userHandle (= v7 user.id) から復元する。user.id 内の outer 鍵は Master で
  //   ラップされているため password で unwrap する。appNameTag は秘密でないため
  //   meta に残し、既知端末は meta から得る。
  const hasMeta = !!meta?.appNameTag;

  // Phase 5.3-J: ハイブリッド経路 (hint で 1-click → 失敗時 picker fallback)。
  //   envelope v7: 新端末は meta が無いので認証を先に実行し、 WebAuthn userHandle
  //   (= v7 user.id) から outer 鍵 / appNameTag を取り出す。
  const credIdHint = (!options.forcePicker && meta?.credentialId)
    ? b64uDecode(meta.credentialId)
    : null;

  let credentialId, prfOutput, userHandle, uv;
  try {
    ({ credentialId, prfOutput, userHandle, uv } = await authenticateWithPasskey(credIdHint, {
      forcePicker: options.forcePicker || false,
    }));
  } catch (e) {
    // hint Passkey が消えてた / NotAllowed (cancel) → picker fallback
    if (credIdHint) {
      console.log("[unlock] hint Passkey unavailable, opening picker:", e?.message);
      ({ credentialId, prfOutput, userHandle, uv } = await authenticateWithPasskey(null, { forcePicker: true }));
    } else {
      throw e;
    }
  }
  // 2026-11-09 素早い解錠 (設計書 §3.3 の 2): userIdKek と pMat はここで明示的に作る (Argon2id の回数は
  //   以前と同じ)。 この端末で素早い解錠を登録できるときだけ、 登録が終わるまで持つ (_quMaybeHold)。
  //   それ以外は関数を出る前に消す。 PRF は _quMaybeHold が写しを持つので、 ここでは必ず消す (2026-11-13)。
  let _quUserIdKek = null, _quPMat = null, _quHeld = false;
  try {
  const credIdHash = await credentialIdToHash(credentialId);

  // outer 鍵は localStorage に保存しない (envelope v7)。常に WebAuthn userHandle
  //   (= v7 user.id) から復元する。user.id 内の outer 鍵は Master でラップされて
  //   いる (envelope-v7-spec.md §3-4) ので password で unwrap する。appNameTag は
  //   秘密でないため、既知端末は meta から / 新端末は user.id から得る。
  let outerKeyBytes, appNameTag, freshDevice = !hasMeta, _abOtherProfileId = null;
  if (userHandle && isUserIdV7(userHandle)) {
    _quUserIdKek = await deriveUserIdKek(userHandle, password);
    const _v7 = await decodeUserIdV7(userHandle, { userIdKek: _quUserIdKek });
    outerKeyBytes = _v7.outerKey;
    // 2026-11-21: 「別の Passkey で開錠する」で、 ほかの記録 (profile) のドライブのパスキーを選んだ: そのドライブの記録で開き、
    //   開けたらその記録へ切り替える (選ばれている記録には書かない)。 どの記録にも無い目印なら今までどおり (開けずに止まる)
    if (hasMeta && _v7.appNameTag?.value && meta.appNameTag?.value && _v7.appNameTag.value !== meta.appNameTag.value) {
      const _other = findProfileForDrive({ tagValue: _v7.appNameTag.value }, { exceptId: getActiveProfileId() });
      if (_other && profileMeta(_other)?.appNameTag?.value === _v7.appNameTag.value) {
        _abOtherProfileId = _other;
        meta = profileMeta(_other);
        console.log("[unlock-AB] 選んだパスキーは、 ほかの記録 " + _other + " のドライブのもの");
      }
    }
    appNameTag = hasMeta ? meta.appNameTag : _v7.appNameTag;
    if (freshDevice) console.log("[unlock-AB] envelope v7: 新端末 — appNameTag を user.id から取得");
  } else {
    throw new Error("この端末のパスキーは envelope v7 形式ではありません。「すでにアカウントがある」から復元してください");
  }

  // 2026-11-21: 入れ替え済み (鍵を入れ替えた口座) なら、 この組で開ける入れ替える前の版を、 見るだけで開く
  const _res = await _resolveLatestForUnlock(hasMeta ? meta : { appNameTag });
  const _replaced = !!_res.replaced;
  const txid = _res.txid;
  if (!txid) throw _replaced ? _replacedError() : new Error("Vault が Arweave 上に見つかりません (まだ書き込みなし？)");
  // Stage 2c Stage D3 + E: outer key を Rust OuterKey handle に wrap して
  //   fetchEnvelope に渡す。 Stage E では session にも保存し、 後続 writeEnvelope
  //   path でも handle 経由で再利用する (= raw bytes 1 回作成→ 多用)。
  let _abOuterKey = null;
  try {
    _abOuterKey = await importOuterKeyAsHandle(outerKeyBytes);
    if (_abOuterKey) _session.outerKeyHandle = _abOuterKey;  // Stage E: write path 用に保存
  } catch (_e) { /* swallow → fallback to raw */ }
  let envelope;
  try {
    ({ envelope } = await fetchEnvelope(txid, _abOuterKey ?? outerKeyBytes));
  } catch (e) {
    // envelope v7 (Master-wrap): outer 鍵は user.id を Master でアンラップして得る。
    //   outer 層の AES-GCM 復号失敗 = outer 鍵が誤り = Master 取り違え、または
    //   別端末で Master 変更後に古い Passkey を選んだ (envelope-v7-spec.md §14)。
    //   UI が「別の Passkey で開錠する」を案内できるよう専用 code を付ける。
    //   network / HTTP 失敗はそのまま投げる (原因を握り潰さない)。
    if (_replaced) throw _replacedError(e);   // 入れ替え済みで、 入れ替える前の最後の版の封も開かない
    if (/Outer envelope decryption failed/.test(e?.message || "")) {
      console.error("[unlock-AB] outer decrypt failed (wrong Master or stale passkey after Master change)");
      const oErr = new Error("unlock_outer_failed_v7");
      oErr.code = "unlock_outer_failed_v7";
      oErr.original = e;
      throw oErr;
    }
    throw e;
  }

  // ★ Phase 5.3-I: 復号 BEFORE patchMeta (間違った Passkey 選択時の汚染防止)
  let vault, path;
  let _restoredTxid = null, _restoredEnvelope = null;   // history フォールバックで使った旧版
  try {
    _quPMat = await derivePMat(password, b64uDecode(envelope.s), envelope.kdfParams);
    var _r = await decryptVaultAuto(envelope, { pMat: _quPMat, prfOutput, credIdHash });
    ({ vault, path } = _r);
  } catch (e) {
    // Phase 7.2-B v2.6 hotfix: K1 未配布 / K1 fetch 失敗 / 機種未登録 などの
    // business mode 固有エラーは「passkey が間違い」では誤解を招くので preserve。
    // それ以外 (= crypto factor 復号失敗) は従来通り passkey_wrong_for_vault に変換し、
    // UI が「別の Passkey で再試行」ボタンを出せるようにする。
    const preserveCodes = new Set([
      "k1_pending",            // K1 が admin から未配布 (= 待機メッセージを表示)
      "k1_fetch_error",        // K1 fetch HTTP error
      "fetch_error",           // generic server fetch error
      "not_member",            // member 登録が無い (= revoked or never joined)
      "revoked",
      "company_inactive",
      "ecies_unwrap_failed",   // K1 unwrap 失敗 (= 機種追加コード 未通過)
      "w_emp_unwrap_failed",   // emp_priv unwrap 失敗 (= K2 不一致 = factor 失敗ではない)
    ]);
    if (e?.code && preserveCodes.has(e.code)) {
      console.error("[unlock-AB] bubbling preserved error:", e?.code, e?.message);
      throw e;  // bubble up with friendly code
    }
    // #161: Master 取り違えと Passkey 取り違えを区別する。
    //   passkeyWrapPresent === true は「この Passkey 用 wrap が envelope に存在した」
    //   = Passkey はこの vault に登録済 (= 正しい)。 wrap はあるのに KEK 復号が失敗した
    //   = もう一方の factor (Master) が不一致。 「別の Passkey で再試行」は誤誘導なので、
    //   master_wrong として bubble し UI に「Master を確認」を出させる。
    if (e?.passkeyWrapPresent === true) {
      console.error("[unlock-AB] master password mismatch (passkey enrolled in vault, KEK derivation failed)");
      const mErr = new Error("master_wrong");
      mErr.code = "master_wrong";
      mErr.original = e;
      throw mErr;
    }
    // 通常の crypto factor 失敗 → passkey 間違い扱い
    //   v2.6 hotfix: 真の失敗原因を必ず log。 これがないと「passkey が違う」 メッセージが
    //   どこから来たのか追跡不能になる。
    console.error("[unlock-AB] decryptVaultAuto failed (wrapping as passkey_wrong_for_vault):",
      e?.message || e, "stack:", e?.stack);
    try {
      console.error("[unlock-AB][diag] usedCredIdHash=" + credIdHash
        + " | env.m=" + (envelope?.m ?? "(2of3)")
        + " | w.b[].h=" + JSON.stringify((envelope?.w?.b || []).map((x) => x.h))
        + " | w.c[].h=" + JSON.stringify((envelope?.w?.c || []).map((x) => x.h))
        + " | hasW.a=" + !!envelope?.w?.a
        + " | txid=" + txid
        + " | metaCredId=" + (meta?.credentialId ?? "(none)"));
    } catch (_) {}
    // ── 「この factor で開ける最新」を取得する: pk-slot の global 最新が手元の Passkey/Master
    //    で開けない場合、 同 appNameTag の Arweave 履歴を新しい順にさかのぼり、 手元の factor で
    //    開ける直近の版を開く (= ユーザー期待: マスター+パスキーの組で開ける最新を返す)。
    try {
      const _hist = await findVaultTxHistory(appNameTag, 10);
      for (const _oldTxid of (_hist || [])) {
        if (!_oldTxid || _oldTxid === txid) continue;
        try {
          const { envelope: _oldEnv } = await fetchEnvelope(_oldTxid, _abOuterKey ?? outerKeyBytes);
          const _r2 = await decryptVaultAuto(_oldEnv, { password, prfOutput, credIdHash });
          if (_r2?.vault) {
            console.warn("[unlock-AB] history フォールバック: 最新 " + txid + " が読めず " + _oldTxid + " で復旧 (path=" + _r2.path + ", credIdHash=" + credIdHash + ", w.b[].h=" + JSON.stringify((_oldEnv?.w?.b||[]).map((x)=>x.h)) + ")");
            _r = _r2; ({ vault, path } = _r2);
            _restoredTxid = _oldTxid; _restoredEnvelope = _oldEnv;
            break;
          }
        } catch (_) { /* この版もダメ → さらに古い版へ */ }
      }
    } catch (_) { /* GraphQL 失敗 → フォールバック不可 */ }
    if (!_restoredTxid) {
      if (_replaced) throw _replacedError(e);
      const retryErr = new Error("passkey_wrong_for_vault");
      retryErr.code = "passkey_wrong_for_vault";
      retryErr.original = e;
      throw retryErr;
    }
  }
  // 見るだけの印: 履歴から戻した (この端末のパスキーが最新に無い) / 入れ替え済み (入れ替える前の版)
  const _abRestored = _replaced
    ? { restoredTxid: _restoredTxid ?? txid, latestTxid: null, via: "replaced" }
    : (_restoredTxid ? { restoredTxid: _restoredTxid, latestTxid: txid } : null);

  // 復号成功 → この credentialId は確かに **この vault に登録済**と確認できた。
  //   既知端末: meta を patch。 新端末 (envelope v7): meta を新規作成。
  // 2026-11-21: ほかの記録のドライブのパスキーで開いたときは、 その記録へ切り替えてから書く
  if (_abOtherProfileId) {
    const _from = getActiveProfileId();
    setActiveProfileId(_abOtherProfileId);
    _profileSwitchNotice = { fromProfileId: _from, toProfileId: _abOtherProfileId, created: false, via: "passkey" };
  }
  if (freshDevice) {
    writeMeta({
      appNameTag,
      credentialId: b64uEncode(credentialId),
      credIdHash,
      latestTxId: txid,
    });
    console.log("[unlock-AB] envelope v7: 新端末の meta を新規作成");
  } else if (!meta.credentialId || meta.credentialId !== b64uEncode(credentialId)) {
    patchMeta({ credentialId: b64uEncode(credentialId), credIdHash });
  }
  await openSession({
    vault, mekKey: _r?.mekKey,  // Phase 7.3-A.3
    mekHkdfKey: _r?.mekHkdfKey ?? null,  // Phase 7.3-A.7b
    outerKeyBytes,
    appNameTag,
    recoveryMaterial: null,
    credIdHash, credentialId,
    latestTxId: _restoredTxid ?? txid,
    lastEnvelope: _restoredEnvelope ?? envelope,
    restoredFromHistory: _abRestored,
    k2Handle: _r?.k2Handle ?? null,
    signingKey: _r?.signingKey ?? null,
    empPrivKey: _r?.empPrivKey ?? null,
    empPrivHandle: _r?.empPrivHandle ?? null,  // F8 step 3a
    k1Version: _r?.k1Version ?? null,
  });
  patchMeta({ latestTxId: txid });
  // マスターの写し: 最新の版を AB で開けたときだけ (履歴から戻した版では、 打ったマスターが今のものとは限らない)
  if (path === "AB" && !_abRestored) await _masterCopyAfterTyped(password, options.masterLang);

  // iOS autofill: 解錠 secret(secret.bin) と entries(identity) を native へ。
  provisionIosAutofill({ prfOutput, userHandle, credIdHash });
  // Android TWA autofill: 最後に解錠した Vault として直行キャッシュを上書き。
  provisionAndroidAutofill({ credentialId, userHandle });
  registerIosAutofillIdentities(vault);

  // 素早い解錠: 最新の版を AB で開けたときだけ (履歴から戻した版や別の経路では、 値が古い。 設計書 §3.4 の 7)。
  _quHeld = _quMaybeHold({
    pMat: _quPMat, userIdKek: _quUserIdKek, prfOutput, credentialId, credIdHash, userHandle, uv,
    envelope: _restoredEnvelope ?? envelope, path, restored: !!_abRestored,
  });

  return { vault, latestTxId: txid, path };
  } finally {
    if (!_quHeld) {
      if (_quPMat) _quPMat.fill(0);
      if (_quUserIdKek) _quUserIdKek.fill(0);
    }
    _wipePrf(prfOutput);
  }
}

// 2026-11-21: 要素の失敗でない (会社の鍵の配布待ちなど) ので、 さかのぼらずにそのまま投げる (AB と同じ)
const _UNLOCK_PRESERVE_CODES = new Set([
  "k1_pending", "k1_fetch_error", "fetch_error", "not_member", "revoked", "company_inactive",
  "ecies_unwrap_failed", "w_emp_unwrap_failed",
]);
let _acArgon2Count = 0;   // 直近の AC 解錠で Argon2 (derivePMat) を回した数 (検査用)
/** 検査用: 直近のマスター + Recovery の解錠で Argon2 を回した数 */
export function _acUnlockArgon2CountForTest() { return _acArgon2Count; }

/**
 * Path AC: Master + Recovery
 *   2026-11-21 (八巻さん「さかのぼり＋入れ替え検知」): パスキー (AB) と同じく、 最新がこの組で開けなければ古い版に
 *   さかのぼって見るだけで開く (restoredFromHistory via "ac"、 保存は止まる)。 鍵を入れ替えた口座なら、 入れ替える前の版を
 *   見るだけで開く (via "replaced")。 Argon2 は (salt, kdfParams) ごとに 1 回だけ (打ち間違いでも時間はほぼ今と同じ)。
 */
export async function unlockWithPasswordAndRecovery(password, recoveryString, opts = {}) {
  assertRustCryptoUsable();  // Stage 2 Phase C: WASM 不在なら WebAuthn 前に止める (同期、 await なし)
  const recoveryMaterial = deriveRMat(recoveryString);
  const outerKeyBytes = deriveOuterKeyBytes(recoveryMaterial);
  // Stage 2c Stage F: outer key を Rust OuterKey handle に wrap (= 全 fetchEnvelope で再利用)。
  //   Rust 未 load 時は null で、 fallback で raw bytes path を使う。
  let _acOuterKey = null;
  try { _acOuterKey = await importOuterKeyAsHandle(outerKeyBytes); } catch (_e) {}
  const appNameTag = deriveAppNameTag(recoveryMaterial);  // bootstrap (tier 未定) {name,value}
  // Phase 6.4.1: tier qualifier で並列検索 — 5 tier の最新 tx を 1 GraphQL で取得
  // Phase 7.1-G.3: opts.companyId が指定されていれば corp::<companyId> tag も検索に含める
  //   (= corp tier の admin が別端末から Recovery で復元する時に必要)
  const tags = deriveAllAppNameTags(recoveryMaterial, opts.companyId || null);
  // fix(bootstrap/business recovery): 新規作成直後(tier 未確定)や business/corp vault の
  //   最新 tx は null(=tier 無し) タグで書かれる (emergency-restore-main.js と同じ前提)。
  //   Phase 7.4.1 で dev 期 legacy を除外した際に bootstrap/business を巻き添えで漏らして
  //   いたため、 端末追加 Recovery で「vault が見つからない」となっていた。 null タグも探す。
  const bootstrapTag = deriveAppNameTag(recoveryMaterial, null);
  const tagList = [bootstrapTag, tags.free, tags.paid, tags.private];
  if (tags.corp) tagList.push(tags.corp);  // 各 {name,value}
  // Phase 7.2-B (α): 優先順位を server-first に: multi-device で正しい挙動。
  //   1. server vlatest hint (= 権威、 楽観的ロックと同じ source) — multi-device で最新確実
  //   2. meta.latestTxId (= local hint、 server 不到達 / 旧 vault で vlatest 未記録時の fallback)
  //   3. GraphQL fallback (= 真の legacy 救済)
  let txid = null;
  let matchedAppName = null;
  let envelope = null;
  let serverHintTxid = null;
  let _acFromCandidates = false;   // GraphQL の候補から選んだ (最新とは限らない)
  let _acStale = null;             // 2026-11-21: より新しい候補を、 打った組では開けなかった (最新でない版で開いた)
  let _acReplaced = false;         // 2026-11-21: サーバーが「入れ替え済み」と答えた (この Recovery の目印は入れ替える前のもの)
  // pMat (Argon2) は (salt, kdfParams) ごとに 1 回だけ作り、 版を試すたびに使い回す
  const _pmCache = new Map();
  _acArgon2Count = 0;
  const _acDecrypt = async (env) => {
    const k = String(env?.s) + "|" + JSON.stringify(env?.kdfParams ?? null);
    if (!_pmCache.has(k)) {
      _acArgon2Count++;
      _pmCache.set(k, await derivePMat(password, b64uDecode(env.s), env.kdfParams));
    }
    return await decryptVaultAuto(env, { pMat: _pmCache.get(k), recoveryMaterial });
  };
  try {
  for (const t of tagList) {
    if (!t?.value) continue;
    const hint = await fetchServerVaultLatest(t.value);
    if (hint?.replaced) { _acReplaced = true; break; }
    if (hint?.txid) {
      serverHintTxid = hint.txid;
      console.log("[unlock-AC] server hint: latest is " + hint.txid + ", fetching with retry...");
      const r = await _fetchServerHintedWithRetry(hint.txid, outerKeyBytes, (n, total) => {
        if (n > 1) console.log(`[unlock-AC] Arweave 伝播待ち... (${n}/${total})`);
      });
      if (r?.envelope) {
        envelope = r.envelope;
        txid = hint.txid;
        matchedAppName = t;
        console.log("[unlock-AC] using server vlatest hint (= " + hint.txid + ")");
      }
      break;
    }
  }
  if (serverHintTxid && !envelope) {
    throw new Error("Server は最新を " + serverHintTxid + " と認識していますが、 Arweave からまだ取得できません (= bundling 中)。 少し待ってから再試行してください。");
  }
  // server hint 無し (= legacy vault) → meta fallback (入れ替え済みなら候補から選ぶ)
  if (!envelope && !_acReplaced) {
    const metaTxId = readMeta()?.latestTxId;
    if (metaTxId) {
      try {
        const r = await fetchEnvelope(metaTxId, _acOuterKey ?? outerKeyBytes);
        if (r?.envelope) {
          txid = metaTxId;
          matchedAppName = readMeta()?.currentAppNameTag || readMeta()?.appNameTag || null;
          envelope = r.envelope;
          console.log("[unlock-AC] no server hint, using meta.latestTxId (= " + metaTxId + ")");
        }
      } catch (e) {
        console.warn("[unlock-AC] meta.latestTxId fetch failed:", e?.message);
      }
    }
  }
  if (!envelope) {
    // GraphQL candidates を順番に試す (phantom tx を回避)
    //   各 candidate を fetch + outer 復号 + Path AC 復号まで試行、 成功した時点で確定
    const found = await findLatestVaultTxAcrossTiers(tagList);
    if (!found?.txid) throw new Error("この Recovery に対応する vault が Arweave 上に見つかりません");
    const candidates = found.candidates || [{ txid: found.txid, appName: found.appName }];
    let lastErr = null;
    // 2026-11-21 (八巻さん「出して」): 外側の封は開けた (fetchEnvelope が通った) のに、 打った組 (マスター + Recovery) では
    //   中身を開けなかった、 いちばん新しい候補。 これより古い候補を選んだら「最新でない版で開いた」とみなし、 AB の履歴
    //   フォールバックと同じく restoredFromHistory を立てて保存を止める (別の端末でマスターを変えたあと、 古いマスターを
    //   打ったとき。 外側の鍵は Recovery から作るので変わらない)。 取得できなかっただけの候補 (phantom tx・配信待ち) は
    //   数えない (候補を試す仕組みは、 もともとそのため)。
    let _acNewestUnopened = null;
    for (const cand of candidates) {
      let r = null;
      try {
        r = await fetchEnvelope(cand.txid, _acOuterKey ?? outerKeyBytes);
      } catch (e) {
        lastErr = e;
        console.warn("[unlock-AC] candidate " + cand.txid + " を取得できない、 次へ:", e?.message);
        continue;
      }
      if (!r?.envelope) continue;
      let test = null;
      try {
        // 試しに decrypt して factors が通るか確認
        test = await _acDecrypt(r.envelope);
      } catch (e) {
        lastErr = e;
        console.warn("[unlock-AC] candidate " + cand.txid + " はこの組で開けない、 次へ:", e?.message);
      }
      if (!test) {
        if (!_acNewestUnopened) _acNewestUnopened = cand.txid;
        continue;
      }
      envelope = r.envelope;
      txid = cand.txid;
      matchedAppName = cand.appName;
      _acFromCandidates = true;
      if (_acReplaced) _acStale = { restoredTxid: cand.txid, latestTxid: null, via: "replaced" };
      else if (_acNewestUnopened) _acStale = { restoredTxid: cand.txid, latestTxid: _acNewestUnopened, via: "ac" };
      console.log("[unlock-AC] selected candidate " + cand.txid + " (height=" + cand.height + ")" + (_acStale ? " — newer " + _acNewestUnopened + " did not open with this set" : ""));
      // decryptVaultAuto は既に走ったので結果を再利用、 後段の decryptVaultAuto 呼出を skip
      var _rAC_cached = test;
      break;
    }
    if (!envelope) throw _acReplaced ? _replacedError(lastErr) : (lastErr || new Error("どの candidate でも復号できませんでした"));
  }
  // candidates iteration で _rAC_cached が set されていれば使用、 さもなくば復号する
  let _rAC = (typeof _rAC_cached !== "undefined" && _rAC_cached) ? _rAC_cached : null;
  let _acWalk = null;   // 2026-11-21: 最新がこの組で開けず、 さかのぼって開いた版 { txid, envelope }
  if (!_rAC) {
    try {
      _rAC = await _acDecrypt(envelope);
    } catch (e) {
      if (e?.code && _UNLOCK_PRESERVE_CODES.has(e.code)) throw e;
      // 最新 (サーバーのヒントか meta) の封は開いたのに、 この組では中身を開けない: 同じ目印の履歴をさかのぼる
      //   (別の端末でマスターを変えたあと、 古いマスターを打ったなど)。 取得できない版は飛ばす。
      let _hist = null;
      try { _hist = await findVaultTxHistory(matchedAppName || bootstrapTag, 10); } catch (_) { _hist = null; }
      for (const _old of (_hist || [])) {
        if (!_old || _old === txid) continue;
        let _r2 = null;
        try { _r2 = await fetchEnvelope(_old, _acOuterKey ?? outerKeyBytes); } catch (_) { continue; }
        if (!_r2?.envelope) continue;
        try {
          const _d = await _acDecrypt(_r2.envelope);
          if (_d?.vault) { _rAC = _d; _acWalk = { txid: _old, envelope: _r2.envelope }; break; }
        } catch (_) { /* この版も開けない → さらに古い版へ */ }
      }
      if (!_rAC) throw e;   // どの版も開けない = 今と同じエラー (打ち間違いなど)
      console.warn("[unlock-AC] 最新 " + txid + " はこの組で開けず、 " + _acWalk.txid + " で開いた (見るだけ)");
    }
  }
  const { vault, path } = _rAC;
  // 見るだけの印: さかのぼった (via ac) / 候補の道で新しい版を飛ばした (via ac) / 入れ替え済み (via replaced)
  const _acRestored = _acWalk ? { restoredTxid: _acWalk.txid, latestTxid: txid, via: "ac" } : _acStale;
  const _openedTxid = _acWalk ? _acWalk.txid : txid;
  const _openedEnvelope = _acWalk ? _acWalk.envelope : envelope;
  // 入れ替え済み (古い組) で開いたときは、 この端末の meta を古い目印で上書きしない (この端末が新しい組の meta を
  //   持っていたら、 次のパスキーの解錠が古い目印を見てしまう)。 初めての端末なら meta を作らない。
  if (!(_acRestored && _acRestored.via === "replaced")) {
    // 2026-11-21: 開いたドライブが、 選ばれている記録のドライブと違えば、 そのドライブの記録へ切り替えてから書く
    _routeUnlockToDriveProfile(await _openedDrive(appNameTag?.value, _rAC?.signingKey, vault), vault, "recovery");
    writeMeta({
      appNameTag,            // legacy 固定 (後方互換)
      currentAppNameTag: matchedAppName,  // 現実際の latest が居る tag
      // さかのぼったときも、 meta は本当の最新を指したまま (次も最新から試す)
      latestTxId: (_acRestored && _acRestored.via === "ac" && _acRestored.latestTxid) ? _acRestored.latestTxid : txid,
    });
  }
  await openSession({
    vault, mekKey: _rAC?.mekKey,  // Phase 7.3-A.3
    mekHkdfKey: _rAC?.mekHkdfKey ?? null,  // Phase 7.3-A.7b
    outerKeyBytes, appNameTag,
    currentAppNameTag: matchedAppName,
    currentTierQualifier: null,  // refreshTierQualifier() で server から取得
    recoveryMaterial,
    recoverySecret: recoveryString,  // Phase 7.0w-AP: 文字列も session に保持
    credIdHash: null, credentialId: null,
    latestTxId: _openedTxid,
    lastEnvelope: _openedEnvelope,
    restoredFromHistory: _acRestored,   // 2026-11-21: 最新でない版・入れ替える前の版で開いたら保存を止める
    k2Handle: _rAC?.k2Handle ?? null,
    signingKey: _rAC?.signingKey ?? null,
    empPrivKey: _rAC?.empPrivKey ?? null,
    empPrivHandle: _rAC?.empPrivHandle ?? null,  // F8 step 3a
    k1Version: _rAC?.k1Version ?? null,
  });
  // マスターの写し: サーバが最新と言う版 (か、 この端末が最後に見た版) をマスター + Recovery で開けたとき
  if ((path === "AC" || path === "AB") && !_acFromCandidates && !_acRestored) await _masterCopyAfterTyped(password, opts.masterLang);
  return { vault, latestTxId: txid, path };
  } finally {
    for (const _pm of _pmCache.values()) { try { _pm?.fill?.(0); } catch (_) {} }
  }
}

/**
 * Path BC: Passkey + Recovery (Master 忘却時)
 *
 * Phase 7.0w-AH #102 (Deep Recovery Phase A):
 *   - 4 tier 並列検索で最新 envelope を取得
 *   - credIdHash で filter せず envelope.w.c の **全 wrap_kr を総当たり**
 *     (= ローカル meta が古い / picker で別 Passkey が選ばれた / 別 deployment
 *      由来の envelope でも、PRF が一致する wrap が 1 つでもあれば復号成功)
 *   - 失敗時は options.forcePicker=true で picker 強制再表示し別 Passkey で retry
 *
 * @param {string} recoveryString  "RS1-..." 文字列
 * @param {object} [options]
 *   forcePicker: 強制的に Passkey picker を出す (= local hint を無視)
 */
export async function unlockWithPasskeyAndRecovery(recoveryString, options = {}) {
  assertRustCryptoUsable();  // Stage 2 Phase C: WASM 不在なら WebAuthn 前に止める (同期、 await なし)
  const recoveryMaterial = deriveRMat(recoveryString);
  const outerKeyBytes = deriveOuterKeyBytes(recoveryMaterial);
  // Stage 2c Stage F: outer key を Rust OuterKey handle に wrap (= 全 fetchEnvelope で再利用)
  let _bcOuterKey = null;
  try { _bcOuterKey = await importOuterKeyAsHandle(outerKeyBytes); } catch (_e) {}
  const appNameTag = deriveAppNameTag(recoveryMaterial);  // bootstrap (tier 未定) {name,value}
  // Phase 6.4.1 + 7.1-G.3: tier qualifier で並列検索 (Path BC でも同じ防御)。
  //   options.companyId 指定があれば corp::<companyId> も検索リストに追加。
  const tags = deriveAllAppNameTags(recoveryMaterial, options.companyId || null);
  // fix(bootstrap/business recovery): null(=tier 無し) タグも検索 (Path BC も同防御)。
  //   新規作成直後や business/corp vault の最新 tx は null タグで write されるため。
  const bootstrapTag = deriveAppNameTag(recoveryMaterial, null);
  const tagList = [bootstrapTag, tags.free, tags.paid, tags.private];
  if (tags.corp) tagList.push(tags.corp);
  // Phase 7.2-B (α): server-first 優先順位
  let txid = null;
  let matchedAppName = null;
  let envelope = null;
  let serverHintTxid = null;
  for (const t of tagList) {
    if (!t?.value) continue;
    const hint = await fetchServerVaultLatest(t.value);
    if (hint?.txid) {
      serverHintTxid = hint.txid;
      console.log("[unlock-BC] server hint: latest is " + hint.txid + ", fetching with retry...");
      const r = await _fetchServerHintedWithRetry(hint.txid, outerKeyBytes, (n, total) => {
        if (n > 1) console.log(`[unlock-BC] Arweave 伝播待ち... (${n}/${total})`);
      });
      if (r?.envelope) {
        envelope = r.envelope;
        txid = hint.txid;
        matchedAppName = t;
        console.log("[unlock-BC] using server vlatest hint (= " + hint.txid + ")");
      }
      break;
    }
  }
  if (serverHintTxid && !envelope) {
    throw new Error("Server は最新を " + serverHintTxid + " と認識していますが、 Arweave からまだ取得できません (= bundling 中)。 少し待ってから再試行してください。");
  }
  if (!envelope) {
    const metaTxId = readMeta()?.latestTxId;
    if (metaTxId) {
      try {
        const r = await fetchEnvelope(metaTxId, _bcOuterKey ?? outerKeyBytes);
        if (r?.envelope) {
          txid = metaTxId;
          matchedAppName = readMeta()?.currentAppNameTag || readMeta()?.appNameTag || null;
          envelope = r.envelope;
          console.log("[unlock-BC] no server hint, using meta.latestTxId (= " + metaTxId + ")");
        }
      } catch (e) {
        console.warn("[unlock-BC] meta.latestTxId fetch failed:", e?.message);
      }
    }
  }
  if (!envelope) {
    // GraphQL candidates を順番に試す。 BC では outer 復号 OK までで確定
    //   (= Path BC の wrap_c 検証は後段の decryptVaultAuto で行う)
    const found = await findLatestVaultTxAcrossTiers(tagList);
    if (!found?.txid) throw new Error("この Recovery に対応する vault が Arweave 上に見つかりません");
    const candidates = found.candidates || [{ txid: found.txid, appName: found.appName }];
    let lastErr = null;
    for (const cand of candidates) {
      try {
        const r = await fetchEnvelope(cand.txid, _bcOuterKey ?? outerKeyBytes);
        if (r?.envelope) {
          envelope = r.envelope;
          txid = cand.txid;
          matchedAppName = cand.appName;
          console.log("[unlock-BC] selected candidate " + cand.txid + " (height=" + cand.height + ")");
          break;
        }
      } catch (e) {
        lastErr = e;
        console.warn("[unlock-BC] candidate " + cand.txid + " fetch 失敗、 次へ:", e?.message);
      }
    }
    if (!envelope) throw lastErr || new Error("どの candidate でも取得できませんでした");
  }
  // Phase 7.2-B (α) debug: 取得した envelope の構造を log
  console.log("[unlock-BC] fetched envelope:", {
    txid,
    metaLatestTxId: readMeta()?.latestTxId,
    sameAsMeta: txid === readMeta()?.latestTxId,
    matchedAppName,
    envelopeMode: envelope?.m,
    wrapBCount: envelope?.w?.b?.length || 0,
    wrapCCount: envelope?.w?.c?.length || 0,
    wrapBHashes: envelope?.w?.b?.map(w=>w.h),
    wrapCHashes: envelope?.w?.c?.map(w=>w.h),
  });
  // 2026-11-21 (八巻さん「作って欲しい」): 記録のパスキー 1 つに絞るのは、 そのパスキーがこの版の w.c (パスキー + Recovery) に
  //   あるときだけ。 選ばれている記録が別のドライブのもの・記録のパスキーがこのドライブに入っていないときは、 最初から
  //   選ぶ画面 (allowCredentials 0) にする (Android で、 別のドライブのパスキーを 1 つに絞って求め、 4 回とも返らなかった)。
  const _bcWc = (envelope?.w?.c || []).map((w) => w.h);
  const _bcMeta = readMeta();
  const _bcMetaInDrive = !!(_bcMeta?.credentialId && _bcMeta?.credIdHash && _bcWc.includes(_bcMeta.credIdHash));
  const _bcPicker = !!options.forcePicker || !_bcMetaInDrive;
  const credIdHint = _bcPicker ? null : b64uDecode(_bcMeta.credentialId);
  let credentialId, prfOutput;
  try {
    ({ credentialId, prfOutput } = await authenticateWithPasskey(credIdHint, { forcePicker: _bcPicker }));
  } catch (e) {
    // 記録のパスキーで断られた (見つからない・取り消し) ときは、 聞き直さずに 1 回だけ選ぶ画面で求め直す。 返事が無かった
    //   (passkey_no_response) ときは、 前の求めが残っていて断られるので、 求め直さずに投げる (画面は読み込み直しを案内する)
    if (!credIdHint || e?.code === "passkey_no_response" || e?.code === "prf_unsupported") throw e;
    console.log("[unlock-BC] 記録のパスキーで開けなかったので、 選ぶ画面で求め直す:", e?.name, e?.message);
    ({ credentialId, prfOutput } = await authenticateWithPasskey(null, { forcePicker: true }));
  }
  const credIdHash = await credentialIdToHash(credentialId);
  // 選んだパスキーが、 このドライブ (この版の w.c) に入っていない: 復号を試さずに知らせる (画面がもう一度選ばせる)
  if (_bcWc.length && !_bcWc.includes(credIdHash)) {
    _wipePrf(prfOutput);
    const notIn = new Error("選んだパスキーは、 このドライブに入っていません");
    notIn.code = "bc_passkey_not_in_drive";
    throw notIn;
  }
  console.log("[unlock-BC] auth result:", {
    credIdHash,
    metaCredIdHash: readMeta()?.credIdHash,
    sameAsMeta: credIdHash === readMeta()?.credIdHash,
    inEnvelopeWrapC: envelope?.w?.c?.some(w => w.h === credIdHash),
  });
  // Phase 7.0w-AH #102 core: credIdHash を decryptVault に **渡さない**。
  //   → decryptVault は envelope.w.c の全 wrap を試行し、PRF が一致する 1 つを
  //     見つけたら復号成功。ローカル credIdHash が壊れていても OK。
  let vault, path;
  try {
    var _rBC = await decryptVaultAuto(envelope, {
      prfOutput, recoveryMaterial,  // credIdHash 意図的に省略 = 全 wrap 総当たり
    });
    ({ vault, path } = _rBC);
  } catch (e) {
    // Phase 7.2-B (α) debug: 実際の error 原因を console に出す
    //   (= 「deep_recovery_passkey_not_registered」 で renaming される前の生エラー)
    console.error("[unlock-BC] decryptVaultAuto 失敗:", {
      message: e?.message,
      code: e?.code,
      status: e?.status,
      stack: e?.stack?.split("\n").slice(0, 5).join("\n"),
    });
    const retryErr = new Error("deep_recovery_passkey_not_registered");
    retryErr.code = "deep_recovery_passkey_not_registered";
    retryErr.original = e;
    throw retryErr;
  } finally {
    _wipePrf(prfOutput);   // PRF はここで使い終わり (2026-11-13)
  }
  // 2026-11-21: 開いたドライブが、 選ばれている記録のドライブと違えば、 そのドライブの記録へ切り替えてから書く
  _routeUnlockToDriveProfile(await _openedDrive(appNameTag?.value, _rBC?.signingKey, vault), vault, "recovery");
  writeMeta({
    appNameTag,
    currentAppNameTag: matchedAppName,
    credIdHash, credentialId: b64uEncode(credentialId),
    latestTxId: txid,
  });
  await openSession({
    vault, mekKey: _rBC?.mekKey,  // Phase 7.3-A.3
    mekHkdfKey: _rBC?.mekHkdfKey ?? null,  // Phase 7.3-A.7b
    outerKeyBytes, appNameTag,
    currentAppNameTag: matchedAppName,
    currentTierQualifier: null,
    recoveryMaterial,
    recoverySecret: recoveryString,  // Phase 7.0w-AP
    credIdHash, credentialId,
    latestTxId: txid,
    lastEnvelope: envelope,
    k2Handle: _rBC?.k2Handle ?? null,
    signingKey: _rBC?.signingKey ?? null,
    empPrivKey: _rBC?.empPrivKey ?? null,
    empPrivHandle: _rBC?.empPrivHandle ?? null,  // F8 step 3a
    k1Version: _rBC?.k1Version ?? null,
  });
  return { vault, latestTxId: txid, path };
}

// ---------------------------------------------------------------------------
// resolveLatestTxIdForUnlock — server hint → fallback to GraphQL
// 注: unlock 前は signingState がないので、localStorage hint と GraphQL のみ。
// ---------------------------------------------------------------------------

async function _resolveLatestForUnlock(meta) {
  let replaced = false;   // 2026-11-21: サーバーが「入れ替え済み」と答えた (鍵を入れ替えた口座)
  // Phase 7.2-B (α): server vlatest を最優先 (= 楽観的ロックと同じ source、 multi-device 安全)
  //   v2.6 hotfix: currentAppNameTag (= tier 派生) と appNameTag (= legacy null tier)
  //   の **両方** を順に試行する。 旧コードは currentAppNameTag が存在すれば appNameTag を
  //   試さなかったため、 business member の signup は legacy tag で write した のに
  //   refreshTierQualifier が race で "free" tier に上書きした localStorage を使うと
  //   vlatest:<free値> 404 → unlock 不能になっていた。
  // Phase 7.x cross-talk 修正: pkHash 安定キーで slot を直接引くのを最優先にする。
  //   pkHash (= meta.publicKeyHash) は署名鍵 HKDF(MEK / K2) のハッシュで、 tier 非依存・
  //   vault 固有・不変。 ?pk= は account.vaultSlots を直接返し、 タグ照合も
  //   latestVaultTxId フォールバックも通らないので cross-talk しない。
  if (meta?.publicKeyHash) {
    try {
      const slots = await fetchServerVaultSlots(meta.publicKeyHash);
      if (slots?.replaced) {
        replaced = true;
      } else if (slots) {
        const pick = (slots.priority && slots[slots.priority])
          ? slots[slots.priority]
          : (slots.corp || slots.paid || slots.free || null);
        if (pick?.txid) {
          console.log("[resolveLatest-PK] using pk-slot (= " + pick.txid + ", pk=" + meta.publicKeyHash + ")");
          return { txid: pick.txid, replaced: false };
        }
      }
    } catch (e) {
      console.warn("[resolveLatest-PK] pk lookup failed:", e?.message);
    }
  }
  // pkHash hint 無し (= 旧 meta) → legacy: server vlatest を App-Name タグで引く。
  //   ?app= は strict 化済 (slot 不一致なら not_found、 latestVaultTxId フォールバック廃止)。
  const tagValues = [];
  if (meta?.currentAppNameTag?.value) tagValues.push(meta.currentAppNameTag.value);
  if (meta?.appNameTag?.value && meta.appNameTag.value !== meta?.currentAppNameTag?.value) {
    tagValues.push(meta.appNameTag.value);
  }
  for (const tagValue of (replaced ? [] : tagValues)) {
    try {
      const hint = await fetchServerVaultLatest(tagValue);
      if (hint?.replaced) { replaced = true; break; }
      if (hint?.txid) {
        console.log("[resolveLatest-AB] using server vlatest (= " + hint.txid + ", app=" + tagValue + ")");
        return { txid: hint.txid, replaced: false };
      }
    } catch (e) {
      console.warn("[resolveLatest-AB] server vlatest fetch failed for app=" + tagValue + ":", e?.message);
    }
  }
  // 入れ替え済み: この組の目印 (古い目印) の最新 = 入れ替える前の最後の版。 GraphQL を先に (meta は古いことがある)
  if (replaced) {
    let t = null;
    try { if (meta?.currentAppNameTag) t = await findLatestVaultTx(meta.currentAppNameTag); } catch (_) {}
    try { if (!t && meta?.appNameTag) t = await findLatestVaultTx(meta.appNameTag); } catch (_) {}
    return { txid: t || meta?.latestTxId || null, replaced: true };
  }
  // server hint 無し → meta fallback (= legacy or offline) → GraphQL
  if (meta?.latestTxId) return { txid: meta.latestTxId, replaced: false };
  if (meta?.currentAppNameTag) {
    const t = await findLatestVaultTx(meta.currentAppNameTag);
    if (t) return { txid: t, replaced: false };
  }
  if (meta?.appNameTag) return { txid: await findLatestVaultTx(meta.appNameTag), replaced: false };
  return { txid: null, replaced: false };
}

// 2026-11-21: 入れ替え済みのドライブを、 その組では開けない (入れ替える前の版も開けない)
function _replacedError(orig) {
  const e = new Error("vault_replaced: this drive's keys were replaced; this set cannot open it");
  e.code = "vault_replaced";
  if (orig) e.original = orig;
  return e;
}

// 入れ替え済みを扱わない呼び出し元 (素早い解錠・YubiKey 専用) 用: 入れ替え済みなら vault_replaced で止める
async function resolveLatestTxIdForUnlock(meta) {
  const r = await _resolveLatestForUnlock(meta);
  if (r.replaced) throw _replacedError();
  return r.txid;
}

// ---------------------------------------------------------------------------
// saveVault — 本体だけ差し替え (wrap 群は流用、credit 1 消費)
// ---------------------------------------------------------------------------

// 行の credIdHash と session の credential ID が同じパスキーのものか、 一度だけ確かめる (違う行に書かないため)
async function _thisDeviceCredentialIdChecked() {
  const h = _session?.currentCredIdHash;
  const id = _session?.currentCredentialId;
  if (!h || !(id instanceof Uint8Array)) return null;
  const b64 = b64uEncode(id);
  if (_session._credIdChecked === h + "|" + b64) return b64;
  try {
    if ((await credentialIdToHash(id)) !== h) return null;
  } catch (_) { return null; }
  _session._credIdChecked = h + "|" + b64;
  return b64;
}
function _backfillThisDeviceCredentialId(v, b64) {
  try {
    const h = _session?.currentCredIdHash;
    if (!h || !b64 || !Array.isArray(v?.credentials)) return;
    const row = v.credentials.find((c) => c && (c.credIdHash || c.id) === h);
    if (row && !(typeof row.credentialId === "string" && row.credentialId)) row.credentialId = b64;
  } catch (_) { /* 行の補いは任意 (保存は止めない) */ }
}

export async function saveVault(updatedVault, opts = {}) {
  if (!_session) throw new Error("locked — unlock first");
  _assertNoPendingMigration();   // 2026-11-20: 書き込み済み・移し替え待ちの間は、 古い鍵で書かない
  // 2026-11-20: 移し替えが済んだら、 口座の移し替えの許可証は次の保存で本体から外す
  if (_session.voucherSettled) {
    if (updatedVault && typeof updatedVault === "object" && "migrationVoucher" in updatedVault) delete updatedVault.migrationVoucher;
    if (_session.vault && "migrationVoucher" in _session.vault) delete _session.vault.migrationVoucher;
  }
  if (!_session.lastEnvelope) throw new Error("session に直近 envelope がありません");

  // Fix1 (2026-07-17): history フォールバックで開いたセッションからの保存を安全化。
  //   従来は saveVault が restoredFromHistory を検出すると自動で forceOverwrite=true を
  //   立て、楽観ロック(expectedLatestTxId)を黙ってバイパスして「古い(未配信 or 履歴)版＋
  //   この端末の変更」を最新として強制上書きしていた。これが他端末の wrap を落とす恒久
  //   wrap-loss の引き金だった (project_arpass_history_fallback 追記②)。
  //   → 自動 forceOverwrite を廃止し、フォールバックからの保存は既定で安全に中止する。
  //   明示的な救済 (opts.forceOverwrite===true, 例: 409 解決モーダルでユーザーが上書きを選択)
  //   のときのみ従来動作。フォールバックは「未配信の一時状態」か「真に最新を失った状態」の
  //   いずれかで、どちらも Master+Recovery で開き直せば非フォールバックの正規セッションになり
  //   安全に保存できる (recovery wrap は全版に在る)。
  if (_session.restoredFromHistory && opts.forceOverwrite !== true) {
    const err = new Error(
      "この端末は最新版の配信待ち（履歴フォールバック）で開いています。この状態から保存すると" +
      "他の端末の解錠鍵を失う恐れがあるため、保存を中止しました。数分待って「最新を再試行」するか、" +
      "マスターパスワード + Recovery で開き直してから保存してください。"
    );
    err.code = "fallback_write_blocked";
    throw err;
  }

  // 2026-11-15: マスターの写し — マスターを打って開いたときに用意した写しを、 このふだんの書き込みに一緒に入れる
  //   (余分な書き込みはしない)。 渡された vault と session の vault の両方に、 その場で入れる (keepSessionVault の
  //   写しでも、 画面側 (app-main の state.vault) が持つオブジェクトでも落とさないように。 2026-11-05 の直しと同じ)。
  //   消した印 (masterCopyOff) があれば入れない。 書き込めたら用意した値を捨てる (失敗したら次の書き込みでまた入れる)。
  const _masterCopyToInject = (_session.masterCopyPending && _masterCopyEligible() &&
    updatedVault.masterCopyOff !== true && _session.vault?.masterCopyOff !== true) ? _session.masterCopyPending : null;
  if (_masterCopyToInject) {
    updatedVault.encryptedMaster = _masterCopyToInject;
    if (_session.vault && _session.vault !== updatedVault) _session.vault.encryptedMaster = _masterCopyToInject;
  }
  // 2026-11-21: この端末のパスキーの行に credential ID が無ければ (前に作った行)、 このふだんの書き込みに足す
  //   (余分な書き込みはしない)。 あとで外したり入れ替えたりしたとき、 パスワードマネージャーに伝えられるように。
  {
    const _myId = await _thisDeviceCredentialIdChecked();
    if (_myId) {
      _backfillThisDeviceCredentialId(updatedVault, _myId);
      if (_session.vault && _session.vault !== updatedVault) _backfillThisDeviceCredentialId(_session.vault, _myId);
    }
  }

  // Phase 7.0w-AH/AP: opportunistic migration — session に Recovery 原文字列があり、
  // vault にまだ encryptedRecovery (v=2 文字列形式) が無ければ inject。
  // v=1 (legacy rMat) が残っていれば v=2 で上書きして再表示可能化。
  // Phase 7.2-B: business mode は encryptedRecovery を持たない (admin が保管)
  const isBusinessMode = _session.lastEnvelope.m === "business";
  // 修正(recovery K1非依存化): personal は従来通り mek(=K2)。 business は K2 (k2Handle/k2HkdfKey) で
  //   保護し、 recoverySecret が session にあれば inject/再inject 可 (= transition/rotation で
  //   壊れた encryptedRecovery を、 recovery key 再入力 → save で修復できる)。
  const needsInjectPersonal = !isBusinessMode && _session.recoverySecret &&
    (!updatedVault.encryptedRecovery || updatedVault.encryptedRecovery.v !== 2);
  const _bizRecKey = isBusinessMode ? _session.k2Handle : null;
  const needsInjectBusiness = isBusinessMode && !!_session.recoverySecret && !!_bizRecKey;
  if (needsInjectPersonal || needsInjectBusiness) {
    const sourceVault = updatedVault;
    // Stage 2 A-3: personal は MEK handle (旧実装の _session.mek は handle 化後 null で throw していた)。
    updatedVault = {
      ...updatedVault,
      encryptedRecovery: await encryptRecoveryWithMek(_session.recoverySecret, needsInjectBusiness ? _bizRecKey : _recoveryKeyBase()),
    };
    // Phase 7.3-A.9 part 1.1: inject 直後に session から文字列を消去。 以後は
    //   vault.encryptedRecovery から復号して取り出す (= decryptRecoveryWithMek 経由)。
    _session.recoverySecret = null;
    // 2026-11-05: keepSessionVault (save-debounce の writeOnly) では session の vault を差し替えないので、
    //   足した encryptedRecovery を渡された写しと session の vault にも入れる (次の書き込みで落とさないように)。
    if (opts.keepSessionVault) {
      sourceVault.encryptedRecovery = updatedVault.encryptedRecovery;
      if (_session.vault) _session.vault.encryptedRecovery = updatedVault.encryptedRecovery;
    }
  }

  // Phase 7.2-B (α) 修正: K1 rotation は admin 意識的 (= rotate-kek 押下時) のみ。
  //   通常 save は MEK / K1 不変、 body のみ再暗号化、 envelope 構造維持 (= ws, w, etc.)。
  //   これにより wrappedBEK / wrappedCEK (= records) の orphan を防ぐ、 全社員が常時アクセス可。
  const ivBody = crypto.getRandomValues(new Uint8Array(12));
  // Phase 2-H2 hotfix: aesGcmEncryptRaw 経由で handle/CryptoKey 自動 dispatch
  //   (H2-prep commit 6f8cd76 で漏れていた saveVault path、 H2-b の mekKey handle 化で発覚)
  if (!_session.mekKey) throw new Error("saveVault: _session.mekKey (handle) 必須 (Rust crypto core)");
  const mekKey = _session.mekKey;
  const padded = padPlaintext(new TextEncoder().encode(JSON.stringify(updatedVault)));
  const bodyCt = await aesGcmEncryptRaw(mekKey, ivBody, padded);

  // envelope v7 増分2: hwkey envelope は w (2-of-3 wrap) も s (salt) も持たず、
  //   代わりに k[] (per-YubiKey で wrap した MEK) を持つ。 hwkey と 2-of-3 で
  //   envelope 構築を分岐する。 旧コードは w を無条件 deep-clone していたため、
  //   hwkey では JSON.parse(JSON.stringify(undefined)) が例外を投げ、保存が
  //   毎回失敗していた (= 追加エントリのデータロス)。
  const isHwkeyMode = _session.lastEnvelope.m === "hwkey";
  const newEnvelope = {
    ..._session.lastEnvelope,  // m, cid, kv, ws, k などすべて保持
    v: VAULT_FORMAT_V5,
    i: b64uEncode(ivBody),
    c: b64uEncode(bodyCt),
  };
  if (isHwkeyMode) {
    // hwkey: k[] を deep clone で維持。 s / w フィールドは存在しない。
    newEnvelope.k = JSON.parse(JSON.stringify(_session.lastEnvelope.k));
  } else {
    // 2-of-3: s (salt) と w (内部 wrap 構造) を維持。
    newEnvelope.s = _session.lastEnvelope.s;
    newEnvelope.w = JSON.parse(JSON.stringify(_session.lastEnvelope.w));
  }
  // #3 (K1 version 自己記述化): business 本体が どの K1 version の mek で暗号化されたかを
  //   envelope に刻む。 解錠側はこれを見て該当 version の K1 を fetch して開く。
  //   _session.k1Version は body 暗号化に使った mek の K1 version (= mekKey の素)。
  if (isBusinessMode && _session.k1Version != null) {
    newEnvelope.k1Version = _session.k1Version;
  } else if (!isBusinessMode && "k1Version" in newEnvelope) {
    // personal/admin に business の k1Version が混入しないよう除去 (spread 由来の保険)。
    delete newEnvelope.k1Version;
  }
  // Phase 6.4.1: tier-aware App-Name を優先 (set されていれば currentAppNameTag、
  // 未 set なら legacy appNameTag に fallback)
  // Phase 7.2-B v2.6 invariant: business mode は currentAppNameTag === appNameTag (= legacy)
  //   でなければならない。 不一致を検出したら強制的に legacy を採用 + warning。
  //   refreshTierQualifier の business-mode null 強制 fix が回帰した時の検出 + 自己治癒。
  //   `isBusinessMode` は同関数の先頭で既に宣言されているので変数名を変える。
  const isBusinessSession = isBusinessMode || _session.vault?.mode === "admin";
  let writeAppName;
  if (isBusinessSession) {
    const cur = _session.currentAppNameTag;
    const leg = _session.appNameTag;
    if (cur && leg && cur.value !== leg.value) {
      console.warn("[saveVault] business mode invariant breach: currentAppNameTag !== appNameTag — forcing legacy tag for write", { cur: cur?.value, leg: leg?.value });
      _session.currentAppNameTag = leg;  // 強制復元 (= 次の unlock で localStorage も legacy になる)
    }
    writeAppName = leg ?? cur;
  } else {
    writeAppName = _session.currentAppNameTag ?? _session.appNameTag;
  }
  let writeResult;
  try {
    writeResult = await writeEnvelope(
      newEnvelope, (_session.outerKeyHandle ?? _session.outerKey ?? _session.outerKeyBytes), writeAppName, _session.signingState,
      {
        expectedLatestTxId: _session.latestTxId,        // Phase 5.3 楽観ロック
        forceOverwrite: opts.forceOverwrite === true,   // Phase 7.1-N.3: 救済 escape hatch (明示時のみ)。Fix1(2026-07-17): restoredFromHistory の自動 forceOverwrite は saveVault 冒頭ガードで廃止 (恒久 wrap-loss 防止)
        tier: _resolveCurrentTier(),                    // Phase 7.2-B v2.6: tier 申告
      }
    );
  } catch (e) {
    // 2026-07-12: Turbo Payment Service 障害 (有料アップロードのみ落ちる) の場合、
    //   <100KiB sponsored パディングで 1 回だけ再暗号化して再試行する。
    //   saveVault は salt/鍵を再生成しない (body のみ再暗号化) ため retry 安全。
    const _outage = e?.code === "upload_failed" || e?.status === 502 || e?.status === 503;
    if (_outage && !opts._emergencyPadRetry) {
      enableEmergencyPad();
      console.warn("[saveVault] storage outage — retrying once with emergency (<100KiB sponsored) padding");
      return await saveVault(updatedVault, { ...opts, _emergencyPadRetry: true });
    }
    throw e;
  }
  if (_masterCopyToInject && _session.masterCopyPending === _masterCopyToInject) _session.masterCopyPending = null;
  // keepSessionVault: 書き込み待ちを残したまま 1 操作だけ書いたので、session の vault (書き込み待ちを含む) はそのまま
  if (!opts.keepSessionVault) _session.vault = updatedVault;
  _session.lastEnvelope = newEnvelope;
  _session.latestTxId = writeResult.txid;
  _recordWrittenTxId(writeResult.txid);  // Phase 7.1-AI
  patchMeta({ latestTxId: writeResult.txid });
  // iOS autofill: vault が変わったので QuickType 候補ストア(ASCredentialIdentityStore)を
  //   全置換で最新化する。 これが無いと削除済みエントリが候補に残り、選択→解錠時に
  //   recordNotFound になる。 (iOS 殻以外は no-op。 追加/編集/削除いずれの saveVault でも反映)
  try { registerIosAutofillIdentities(updatedVault); } catch (_) {}
  // Phase 7.5e: write 完了で server 側 credit が確実に減ったので、 balance cache を
  //   即無効化。 次の refreshHeader (= 直後に呼ばれる) が fresh fetch して header の
  //   credit 表示を更新する。
  invalidateBalanceCache();
  return writeResult;
}

// ---------------------------------------------------------------------------
// addCredentialOnThisDevice — 新端末追加 (常に Recovery 必須、§8.1)
// ---------------------------------------------------------------------------

/**
 * 新端末の初回利用は unlockWithPasswordAndRecovery で開始 → MEK・recovery
 * を手元に持った状態でこの関数を呼ぶ。新 Passkey を作って AB / BC wrap を
 * envelope に追加し、Arweave に書き戻す。
 *
 * @param {string} password           もう一度確認入力させた Master
 * @param {string} userDisplayName    Passkey の表示名
 */
export async function addCredentialOnThisDevice(password, userDisplayName, opts = {}) {
  if (!_session) throw new Error("locked — unlock first");
  // Phase 7.3-A.9: recoveryMaterial が session に raw 不在 (= A.9 で撲滅) でも、
  //   以下の優先順位で transient に derive する:
  //   1. _session.recoverySecret (= 文字列、 unlock 直後 / inject 前のみ)
  //   2. vault.encryptedRecovery から復号 (= 永続化済 Recovery 文字列を取り戻す)
  //   3. どちらも無ければ Recovery 再入力を要求
  let rMatTransient = _session.recoveryMaterial;
  let rMatAllocated = false;
  // task16 (2026-07-17): 呼び出し側 (設定画面の Passkey 追加など、passkey 解錠で
  //   session に recovery が無い状況) が opts.recoverySecret で Recovery を明示的に
  //   渡せるようにする。優先順位: session raw → opts.recoverySecret(ユーザー入力) →
  //   session.recoverySecret → vault.encryptedRecovery 復号。ユーザー入力由来のときは
  //   下で appNameTag 一致を検証し、誤入力で「この Vault で解錠できない孤児パスキー」を
  //   作らないようにする。
  let _rMatFromUserInput = false;
  if (!rMatTransient) {
    let recoveryString = null;
    if (typeof opts.recoverySecret === "string" && opts.recoverySecret.length >= 4) {
      recoveryString = opts.recoverySecret;
      _rMatFromUserInput = true;
    } else if (typeof _session.recoverySecret === "string" && _session.recoverySecret.length >= 4) {
      recoveryString = _session.recoverySecret;
    } else if (_session.vault?.encryptedRecovery) {
      // Stage 2 A-3: 旧実装は _session.mek でゲートしていたため handle 化後は常に skip していた。
      try {
        recoveryString = await getDecryptedRecoveryFromVault();
      } catch (e) {
        console.warn("[addCredential] decryptRecoveryWithMek failed:", e?.message);
      }
    }
    if (typeof recoveryString === "string" && recoveryString.length >= 4) {
      rMatTransient = deriveRMat(recoveryString);
      rMatAllocated = true;
    } else {
      throw new Error("Recovery を要する操作です。マスターパスワード + Recovery で unlock してください");
    }
  }
  // ユーザー入力の Recovery がこの Vault のものか検証 (孤児パスキー防止)。
  //   deriveAppNameTag(rMat, null) = legacy tag。_session.appNameTag も legacy。
  if (_rMatFromUserInput) {
    let _okTag = false;
    try {
      const _tag = deriveAppNameTag(rMatTransient, null);
      _okTag = !!_session.appNameTag && _tag.value === _session.appNameTag.value;
    } catch (_) { _okTag = false; }
    if (!_okTag) {
      if (rMatAllocated) rMatTransient.fill(0);
      const err = new Error("入力された Recovery Secret がこの Vault と一致しません。正しい Recovery Secret を入力してください。");
      err.code = "recovery_mismatch";
      throw err;
    }
  }
  if (!_session.lastEnvelope) {
    if (rMatAllocated) rMatTransient.fill(0);
    throw new Error("session に直近 envelope がありません");
  }
  // envelope v7: 端末追加で作るパスキーも v7 user.id を焼く。これで この端末は
  //   次回以降、localStorage 無しで outer 鍵を user.id から復元できる。outer 鍵は
  //   rMat から導出し、Master でラップして user.id に格納する (encodeUserIdV7)。
  if (!(rMatTransient instanceof Uint8Array))
    throw new Error("addCredential: rMat (bytes) が必要です — マスターパスワード + Recovery で unlock し直してください");
  const _outerKeyBytesForUserId = deriveOuterKeyBytes(rMatTransient);
  const userId = await encodeUserIdV8(_session.appNameTag, _outerKeyBytesForUserId, password);  // v8: 一意化 nonce で他端末パスキーを上書きしない
  _outerKeyBytesForUserId.fill(0);
  const { credentialId, prfOutput, uv: _newUv, store: _newStore } = await createPasskey(userId, userDisplayName, { requireResidentKey: true, ..._followupOpts(opts) });
  try {   // 新しいパスキーの PRF は、 自動入力に渡したあと (書き込みを後に回すとき・失敗したときも) 最後に消す
  const credIdHash = await credentialIdToHash(credentialId);
  let secretToWrap = null;
  let newEnvelope;
  try {
    // Stage 2 A-3: envelope.w の secret (Personal / admin: MEK、 Business: K2) を Master + Recovery
    //   (AC) で handle として開き直して wrap する。 生の secret は作らない。 Business は旧実装の
    //   _deriveTransientMek が business で throw していたため、 社員の端末追加がここで止まっていた。
    secretToWrap = await _deriveTransientSecretHandle({ password, recoveryMaterial: rMatTransient, credIdHash: _session.currentCredIdHash });
    newEnvelope = await addCredential(
      _session.lastEnvelope, secretToWrap, password, rMatTransient, prfOutput, credIdHash
    );
  } finally {
    if (secretToWrap && typeof secretToWrap.free === "function") { try { secretToWrap.free(); } catch (_) {} }
    // Phase 7.3-A.9: transient で確保した rMat は即破棄
    if (rMatAllocated) rMatTransient.fill(0);
  }
  // 2026-10-27: opts.replaceCredIdHash — この端末の古い Passkey を置き換える (Recovery 再発行 Case B の後)。
  //   古い Passkey は user.id に旧 outer 鍵を持つのでもう開けない。その b / c wrap と登録端末リストの行を外す。
  const _replaceHash = (typeof opts.replaceCredIdHash === "string" && opts.replaceCredIdHash !== credIdHash)
    ? opts.replaceCredIdHash : null;
  if (_replaceHash && newEnvelope?.w) {
    newEnvelope.w.b = (newEnvelope.w.b || []).filter((x) => x.h !== _replaceHash);
    newEnvelope.w.c = (newEnvelope.w.c || []).filter((x) => x.h !== _replaceHash);
  }
  // Case B が session に残した生の新 rMat は、作り直しに使い終えたら消す (Phase 7.3-A.9 と同じ扱い)
  if (_replaceHash && _session.recoveryMaterial instanceof Uint8Array) {
    _session.recoveryMaterial.fill(0);
    _session.recoveryMaterial = null;
  }
  // vault.credentials にも端末メタを追加 (UI の登録端末リスト用)
  if (!Array.isArray(_session.vault.credentials)) _session.vault.credentials = [];
  // 同じ credIdHash の行があれば置き換える (同じパスキーの行を二重にしない)。 v8 の user.id は毎回違うので、
  //   新しいパスキーは別の credIdHash になり、 今あるパスキーの行は残る (この操作はいつも「追加」)。
  _session.vault.credentials = _session.vault.credentials.filter((c) => {
    const h = c.credIdHash || c.id;
    return h !== credIdHash && h !== _replaceHash;
  });
  _session.vault.credentials.push({
    credIdHash,
    credentialId: b64uEncode(credentialId),   // 2026-11-21: 外したり入れ替えたりしたとき、 パスワードマネージャーに伝えるため
    name: userDisplayName,
    addedAt: new Date().toISOString(),
    ...(_newStore ? { store: _newStore } : {}),
  });
  // saveVault は本体 c を再暗号化するので、上の変更を反映するため
  // newEnvelope を一旦差し戻してから saveVault を通す
  _session.lastEnvelope = newEnvelope;

  // session の credential 状態は即時更新 (OS Keychain に登録済なので credIdHash は valid)
  _session.currentCredIdHash = credIdHash;
  _session.currentCredentialId = credentialId;

  // Phase 7.0w-AM.1: opts.deferSave === true なら Arweave への書き込みは行わない。
  // caller が scheduleSave(_session.vault) を呼んで dirty 状態にする (= 編集バッジ
  // 'pending' 表示) ことで、後続の entry 変更とまとめて 1 回の saveVault で flush される。
  // restore-btn など「機種追加で即座に書き込みたい」flow は deferSave 指定なし
  // (= 従来通りの即時 saveVault) を使う。
  if (opts.deferSave) {
    patchMeta({
      credIdHash, credentialId: b64uEncode(credentialId),
      // latestTxId は変更しない (Arweave 書き込み未完了)
    });
    return { txid: null, deferred: true };
  }

  // Phase 7.1-AA: saveVault が 409 を投げたケースに備え、OS Passkey の登録は
  // 既に完了しているので credIdHash / credentialId を先行 patchMeta する。
  // これをやらないと、save が失敗した端末では OS には Passkey が残るのに
  // アプリ側 meta から credentialId が消える「使えない端末」状態に陥る
  // (Yamaki 環境 2026-05-14 で発生)。latestTxId は save 成功後に上書き。
  patchMeta({
    credIdHash, credentialId: b64uEncode(credentialId),
    // latestTxId は触らない (Arweave 書き込み未完了)
  });

  // Phase 7.1-Z: opts.forceOverwrite=true なら saveVault に伝播 (= server 楽観
  // ロックを bypass)。restore 時に admin account の corrupted state を踏んだ場合に
  // UI 経由で確認後リトライする用。
  try {
    await saveVault(_session.vault, { forceOverwrite: opts.forceOverwrite === true });
  } catch (e) {
    // 2026-11-23: パスキーは作ったが、 ドライブに書き込めなかった (画面が「書き込めなかった」と分けて出すため)。
    //   新しいパスキーの包みはセッションの中にだけある (次に書き込めたときに入る)。 マスターなし解錠には触らない。
    if (e && typeof e === "object") { try { e.passkeyCreated = true; } catch (_) {} }
    throw e;
  }
  patchMeta({ latestTxId: _session.latestTxId });
  // 2026-11-13: 自動入力にも新しいパスキーを渡す (Recovery の再発行のあとの作り直しでは、 古いパスキーは
  //   古い outer 鍵を持つので、 渡さないとアプリを開き直すまで自動入力が開けない)。 書き込みを後に回す
  //   (deferSave) ときは、 まだサーバに新しいパスキーの包みが無いので渡さない (次の解錠で渡る)。
  _provisionAutofillForNewPasskey({ prfOutput, userHandle: userId, credIdHash, credentialId });
  // 2026-11-21: Recovery の作り直し (Case A / B) のあとの作り直しが保存できた。 古いパスキーの包みはこの書き込みで外れ、
  //   新しいパスキーで開ける。 作り直しの前に控えた古いパスキー (この端末のものと、 ほかの端末の行に残っているもの) を伝える
  let passkeyCleanup;
  const _pc = _session.pendingPasskeyCleanup;
  if (_replaceHash && _pc && _pc.forCredIdHash === _replaceHash) {
    _session.pendingPasskeyCleanup = null;
    passkeyCleanup = await signalOldPasskeysGone({
      oldCredentialIds: _pc.credentialIds, oldUserHandles: _pc.userHandles,
      newCredentialId: b64uEncode(credentialId), newUserHandle: b64uEncode(userId),
    });
    passkeyCleanup.others = _pc.others;
  }
  // 2026-11-23: 書き込めた。 マスターなし解錠が ON なら新しいパスキーにつなぎ直し、 OFF なら値を持つ (_quAfterNewPasskey)。
  //   呼び出し側が opts.quickUnlock ({ label }) を渡したときだけ。 失敗しても投げない
  let quickUnlock;
  if (opts.quickUnlock) {
    quickUnlock = await _quAfterNewPasskey({
      password, userId, prfOutput, credentialId, credIdHash, uv: !!_newUv, label: opts.quickUnlock.label,
    });
  }
  return { txid: _session.latestTxId, ...(passkeyCleanup ? { passkeyCleanup } : {}), ...(quickUnlock ? { quickUnlock } : {}) };
  } finally {
    _wipePrf(prfOutput);
  }
}

// ---------------------------------------------------------------------------
// verifyCurrentMaster — 入れたマスターが、 このドライブの今のマスターかを確かめる (2026-11-15、マスターの QR の印刷)
//   設定の「マスターを紙に残す」で、 違うマスターを印刷させないために使う。 マスターはどこにも保存していないので、
//   この端末のパスキーと合わせて、 セッションの最新の版 (lastEnvelope) を AB で開けるかで確かめる (素早い解錠を
//   設定から ON にするときと同じ確かめ方)。 何も書き込まない。 作った鍵と PRF はすぐ捨てる。
//   app-main は、 解錠に使ったマスター (state.password) があればそれと比べ、 無いとき (素早い解錠などで開いた) だけ呼ぶ。
//   返すもの: { ok: true } / { ok: false, code: "master_wrong" | "stale" | "master_required" | "locked" | "not_eligible" | ... }
// ---------------------------------------------------------------------------
export async function verifyCurrentMaster(password) {
  if (!_session?.lastEnvelope) return { ok: false, code: "locked" };
  if (typeof password !== "string" || !password) return { ok: false, code: "master_required" };
  if (readMeta()?.mode === "hwkey") return { ok: false, code: "not_eligible" };   // YubiKey モードにはマスターが無い
  const env = _session.lastEnvelope;
  const credIdHint = readMeta()?.credentialId ? b64uDecode(readMeta().credentialId) : null;
  const { credentialId, prfOutput } = await authenticateWithPasskey(credIdHint);
  let pMat = null;
  try {
    const credIdHash = await credentialIdToHash(credentialId);
    // 2026-11-21: この端末のパスキーに AB の包みが無く BC の包みだけがある (別の端末でマスターが変えられたあと、 パスキー +
    //   Recovery で開いた) 個人のドライブでは、 Recovery で確かめる (「マスターを見る」と同じ)
    if (!(env.w?.b || []).some((w) => w.h === credIdHash) && (env.w?.c || []).some((w) => w.h === credIdHash) && _masterCopyEligible()) {
      if (_session.restoredFromHistory) return { ok: false, code: "history" };
      const v = await _verifyMasterWithRecovery(env, password, prfOutput, credIdHash);
      return v.ok ? { ok: true, via: "recovery" } : { ok: false, code: v.code === "stale" ? "master_wrong" : v.code };
    }
    pMat = await derivePMat(password, b64uDecode(env.s), env.kdfParams);
    if (env.m === "business") {
      // ビジネスの K2 の取り出しは pMat と PRF だけなので、 通れば AB
      const k2 = await _extractK2HandleFromBusinessEnvelope(env, { pMat, prfOutput, credIdHash });
      try { k2.free(); } catch (_) {}
      return { ok: true };
    }
    const r = await decryptVault(env, { pMat, prfOutput, credIdHash });
    for (const h of [r.mekKey, r.mekHkdfKey, r.signingKey?.handle]) {
      if (h && typeof h.free === "function") { try { h.free(); } catch (_) {} }
    }
    return r.path === "AB" ? { ok: true } : { ok: false, code: "stale" };
  } catch (e) {
    return { ok: false, code: /no wrap could be opened|no wrap opened/.test(e?.message || "") ? "master_wrong" : (e?.code || "verify_failed") };
  } finally {
    if (pMat) pMat.fill(0);
    _wipePrf(prfOutput);
  }
}

// ---------------------------------------------------------------------------
// changePassword — Master 変更 (Recovery 必須)
// ---------------------------------------------------------------------------

export async function changePasswordUI(newPassword, recoveryString, userDisplayName, opts = {}) {
  if (!_session) throw new Error("locked — unlock first");
  if (!_session.lastEnvelope) throw new Error("session に直近 envelope がありません");
  if (!_session.currentCredIdHash) {
    throw new Error("この端末に Passkey がありません — Recovery + Passkey で改めて unlock してください");
  }
  // 2026-11-13: 書き込めないなら、 パスキーを求める前に止める (epoch も上げない、 パスキーも作らない)
  await _assertCanWriteOrThrow();
  // 現端末 Passkey で再認証して PRF 取得 (MEK/K2 を BC 経路で transient 復元するため)
  const credIdHint = readMeta()?.credentialId ? b64uDecode(readMeta().credentialId) : null;
  const _cpAuth = await authenticateWithPasskey(credIdHint);
  const { prfOutput } = _cpAuth;
  // 2026-11-21: 書き込めたあとに伝える、 この端末の古いパスキー (確かめに使ったもの)。 ほかの端末のパスキーは伝えない:
  //   マスターの変更は AB の包み (マスター + パスキー) だけを新しいパスキーの 1 つにし、 BC の包み (パスキー + Recovery) は
  //   残すので、 ほかの端末のパスキーは Recovery と組めばまだ開ける。 この端末の古いパスキーも BC は残るが、 新しいパスキーが
  //   同じことをする (AB も BC も持つ) ので要らない。
  const _cpOldCredentialId = _cpAuth?.credentialId instanceof Uint8Array ? b64uEncode(_cpAuth.credentialId) : (readMeta()?.credentialId ?? null);
  const _cpOldUserHandle = _cpAuth?.userHandle instanceof Uint8Array ? b64uEncode(_cpAuth.userHandle) : null;
  let recoveryMaterial, mekForReWrap;
  try {
    recoveryMaterial = deriveRMat(recoveryString);
    // Phase 7.3-A.9 part 4 → Stage 2 A-3: secretToWrap (Personal=MEK / Business=K2) は
    //   Passkey + Recovery (BC) で MekKey handle として開き直す (= 生の MEK / K2 を作らない)。
    //   誤った Recovery ならここで失敗し、 新 Passkey は作られない。
    mekForReWrap = await _deriveTransientSecretHandle({
      prfOutput, recoveryMaterial, credIdHash: _session.currentCredIdHash,
    });
  } finally {
    _wipePrf(prfOutput);   // 今のパスキーの PRF はここで使い終わり (2026-11-13)
  }
  let updatedEnv, newCredentialId, newPrfOutput, newCredIdHash, newUserId, _newStore = null, _cpNewUv = false;
  let _cpWriteAttempted = false, _cpWritten = false;
  try {   // 新しいパスキーの PRF は、 自動入力に渡したあと (失敗したときも) 最後に消す
  const _dispName = (typeof userDisplayName === "string" && userDisplayName.trim())
    ? userDisplayName.trim() : "Arpass";
  try {
    // 2026-11-09 素早い解錠 (設計書 §3.6): マスターを変える前に epoch を上げ、 素早い解錠をすべて無効にする。
    //   古い blob は古い版を開けてしまうので、 上げられなければ変更を止める (fail-closed)。 Recovery の確かめ
    //   (上の _deriveTransientSecretHandle) が済んでから、 新しいパスキーを作る前に行う。
    await _quBumpEpochOrThrow("master_change");
    // envelope v7 (Option A — envelope-v7-spec.md §14): outer 鍵は Master でラップ
    //   して user.id に格納される。user.id は credential 作成後 *不変* なので、
    //   Master を変えるには新 Master でラップした user.id を持つ「新しい Passkey」を
    //   作るしかない。changePassword は全 wraps.pk を破棄し新 Passkey 用 1 個だけに
    //   するので、旧 Master はどの端末でも AB 解錠に使えなくなる。旧 Passkey は OS に
    //   残るが wrap が無く解錠不能 — ユーザーが手動削除する。
    const _outerKeyBytes = deriveOuterKeyBytes(recoveryMaterial);
    try {
      newUserId = await encodeUserIdV8(_session.appNameTag, _outerKeyBytes, newPassword);  // v8: 一意化 nonce
    } finally {
      if (_outerKeyBytes instanceof Uint8Array) _outerKeyBytes.fill(0);
    }
    // 新 Master でラップした user.id を持つ新 Passkey を作成
    const _created = await createPasskey(newUserId, _dispName, { requireResidentKey: true, ..._followupOpts(opts) });
    newCredentialId = _created.credentialId;
    newPrfOutput = _created.prfOutput;
    _cpNewUv = !!_created.uv;
    _newStore = _created.store || null;
    newCredIdHash = await credentialIdToHash(newCredentialId);
    updatedEnv = await changePassword(
      _session.lastEnvelope, mekForReWrap, newCredIdHash,
      newPassword, newPrfOutput, recoveryMaterial
    );
  } finally {
    try { mekForReWrap.free(); } catch (_) {}
    mekForReWrap = null;
  }

  // vault.credentials (登録端末リスト = UI 表示用) を新 Passkey に更新する。
  //   解錠の真実は envelope.w なので本体 c の再暗号化はここでは行わず、次回の
  //   saveVault で永続化される (即時反映が要るのは meta / envelope.w のみ)。
  if (Array.isArray(_session.vault?.credentials)) {
    _session.vault.credentials = _session.vault.credentials.filter(
      (c) => (c.credIdHash || c.id) !== _session.currentCredIdHash
    );
    _session.vault.credentials.push({
      credIdHash: newCredIdHash, credentialId: b64uEncode(newCredentialId), name: _dispName, addedAt: new Date().toISOString(),
      ...(_newStore ? { store: _newStore } : {}),
    });
  }

  // 2026-11-15: マスターの写し (個人の通常モード) を新しいマスターで作り直し、 同じ書き込みの本体に入れる
  //   (古いマスターをドライブに残さない)。 マスターの変更は包みだけを書き換え、 本体は次の保存に任せていたが、
  //   個人の通常モードでは本体もここで書き直す (Case A と同じ作り)。 消した印があれば写しを持たない
  //   (前の版の本体に写しが残っていても、 この書き込みで外れる)。
  let envelopeToWrite = updatedEnv;
  let _newMasterCopy;   // undefined: 本体はそのまま (対象外) / null: 写しを持たない / object: 新しい写し
  const _mcBase = _masterCopyBase();
  if (_mcBase && _session.mekKey && _session.vault) {
    _newMasterCopy = _session.vault.masterCopyOff !== true
      ? await encryptMasterWithMek(newPassword, opts.masterLang || (await _masterCopyLang(_mcBase)) || null, _mcBase)
      : null;
    const bodyVault = { ..._session.vault };
    if (_newMasterCopy) bodyVault.encryptedMaster = _newMasterCopy; else delete bodyVault.encryptedMaster;
    const ivBody = crypto.getRandomValues(new Uint8Array(12));
    const padded = padPlaintext(new TextEncoder().encode(JSON.stringify(bodyVault)));
    const bodyCt = await aesGcmEncryptRaw(_session.mekKey, ivBody, padded);
    envelopeToWrite = { ...updatedEnv, i: b64uEncode(ivBody), c: b64uEncode(bodyCt) };
  }

  _cpWriteAttempted = true;
  const writeResult = await writeEnvelope(
    envelopeToWrite, (_session.outerKeyHandle ?? _session.outerKey ?? _session.outerKeyBytes), _session.appNameTag, _session.signingState,
    { expectedLatestTxId: _session.latestTxId, tier: _resolveCurrentTier() }  // sec-2026-07 報告3: 楽観ロック必須化（stale session からの credential-rotation 巻き戻し防止）
  );
  _cpWritten = true;
  if (_newMasterCopy !== undefined) {
    // その場で書き換える (app-main の state.vault も同じオブジェクト)
    if (_newMasterCopy) _session.vault.encryptedMaster = _newMasterCopy; else delete _session.vault.encryptedMaster;
  }
  _session.masterCopyPending = null;   // 用意していた写しは古いマスターのもの
  _session.lastEnvelope = envelopeToWrite;
  _session.currentCredIdHash = newCredIdHash;
  _session.currentCredentialId = newCredentialId;
  _session.latestTxId = writeResult.txid;
  _recordWrittenTxId(writeResult.txid);  // Phase 7.1-AI
  patchMeta({
    credentialId: b64uEncode(newCredentialId),
    credIdHash: newCredIdHash,
    latestTxId: writeResult.txid,
  });
  // 2026-11-13: 自動入力にも新しいパスキーを渡す (渡さないと、 アプリを開き直すまで自動入力が開けない)
  _provisionAutofillForNewPasskey({
    prfOutput: newPrfOutput, userHandle: newUserId, credIdHash: newCredIdHash, credentialId: newCredentialId,
  });
  // 2026-11-21: 書き込めた (新しいマスター + 新しいパスキーで開ける)。 この端末の古いパスキーを伝える
  const passkeyCleanup = await signalOldPasskeysGone({
    oldCredentialIds: [_cpOldCredentialId], oldUserHandles: [_cpOldUserHandle],
    newCredentialId: b64uEncode(newCredentialId), newUserHandle: b64uEncode(newUserId),
  });
  // 2026-11-23: マスターなし解錠が ON なら、 新しいマスターパスワードと新しいパスキーでつなぎ直す (前は次にマスターパスワードで
  //   開くまで切れたままで、 ロックしたあと 1 回目はマスターなしで開けなかった)。 opts.quickUnlock を渡したときだけ
  let quickUnlock;
  if (opts.quickUnlock) {
    quickUnlock = await _quAfterNewPasskey({
      password: newPassword, userId: newUserId, prfOutput: newPrfOutput, credentialId: newCredentialId,
      credIdHash: newCredIdHash, uv: _cpNewUv, label: opts.quickUnlock.label,
    });
  }
  return { ...writeResult, newPasskeyCreated: true, passkeyCleanup, ...(quickUnlock ? { quickUnlock } : {}) };
  } catch (e) {
    // 2026-11-21: 新しいパスキーを作ったあとで止まった。 書き込む前・書き込みが確かに失敗したときは、 新しいパスキーは
    //   ドライブでは使わないので伝える (返事が無かった書き込みは、 できているかもしれないので伝えない)
    if (newCredentialId && !_cpWritten && !(_cpWriteAttempted && _isIndefiniteWriteError(e))) await _signalOrphanPasskey(e, newCredentialId);
    throw e;
  } finally {
    _wipePrf(newPrfOutput);
  }
}

// ---------------------------------------------------------------------------
// reissueRecovery — Case A / Case B
// ---------------------------------------------------------------------------

export async function reissueRecovery_caseA(password) {
  if (!_session) throw new Error("locked — unlock first");
  const _oldRecovery = _session?.recoverySecret || null;  // Secret Scanning: 旧 index 削除用
  if (!_session.lastEnvelope) throw new Error("session に直近 envelope がありません");
  if (!_session.currentCredIdHash) {
    throw new Error("この端末に Passkey がありません — Recovery + Passkey で unlock してください");
  }
  // 2026-11-13: 書き込めないなら、 パスキーを求める前に止める (epoch を上げない)
  await _assertCanWriteOrThrow();
  const { generateRecoverySecret } = await import("/lib/vault-crypto.js?v=0972c87e");
  const newRecovery = generateRecoverySecret();
  const newRMat = deriveRMat(newRecovery);
  const credIdHint = readMeta()?.credentialId ? b64uDecode(readMeta().credentialId) : null;
  const _caseAAuth = await authenticateWithPasskey(credIdHint);
  const { prfOutput } = _caseAAuth;
  // 2026-11-21: 作り直しのあとに伝える古いパスキー (書き込む前の一覧から控える)
  const _caseACleanup = _caseCleanupPlan(_caseAAuth, _session.currentCredIdHash, _session.vault?.credentials);
  let mekForReWrap = null;
  let result;
  try {
    // Phase 7.3-A.9 part 4 → Stage 2 A-3: secretToWrap (Personal=MEK / Business=K2) は
    //   Master + Passkey (AB) で MekKey handle として開き直す (= 生の MEK / K2 を作らない)。
    mekForReWrap = await _deriveTransientSecretHandle({ password, prfOutput, credIdHash: _session.currentCredIdHash });
    // 2026-11-09 素早い解錠 (設計書 §3.6): 再発行の前に epoch を上げる。 上げられなければ止める (fail-closed)。
    await _quBumpEpochOrThrow("recovery_reissue");
    result = await changeRecovery_caseA(
      _session.lastEnvelope, mekForReWrap, password, _session.currentCredIdHash, prfOutput, newRMat
    );
  } finally {
    try { mekForReWrap?.free(); } catch (_) {}
    _wipePrf(prfOutput);   // PRF はここで使い終わり (2026-11-13)
  }
  // 2026-10-28: 本体の中の vault.encryptedRecovery (「Recovery を表示」の元) を新 Recovery で作り直し、
  //   同じ 1 回の書き込みに載せる。 Case A は MEK を変えないので以前は本体を書き直さず、
  //   encryptedRecovery は旧 Recovery のまま残っていた。 saveVault の補充も personal では
  //   v2 が既にあると上書きしないため、 「Recovery を表示」は旧 Recovery を出し続けていた。
  //   本体の暗号化は saveVault と同じ (現行の MekKey handle + padPlaintext)。
  let envelopeToWrite = result.envelope;
  let newEncryptedRecovery = null;
  let _caseAMasterCopy;   // undefined: 触らない / null: 外す / object: 新しい写し
  const recBase = _recoveryKeyBase();
  if (recBase && _session.mekKey && _session.vault) {
    newEncryptedRecovery = await encryptRecoveryWithMek(newRecovery, recBase);
    const bodyVault = { ..._session.vault, encryptedRecovery: newEncryptedRecovery };
    // 2026-11-15: マスターの写しも、 AB で確かめた今のマスターで作り直す (古い・無い写しを直す。 消した印があれば持たない)
    const _mcBase = _masterCopyBase();
    if (_mcBase) {
      if (_session.vault.masterCopyOff !== true) {
        _caseAMasterCopy = await encryptMasterWithMek(password, (await _masterCopyLang(_mcBase)) || null, _mcBase);
        bodyVault.encryptedMaster = _caseAMasterCopy;
      } else {
        delete bodyVault.encryptedMaster;
        _caseAMasterCopy = null;
      }
    }
    const ivBody = crypto.getRandomValues(new Uint8Array(12));
    const padded = padPlaintext(new TextEncoder().encode(JSON.stringify(bodyVault)));
    const bodyCt = await aesGcmEncryptRaw(_session.mekKey, ivBody, padded);
    envelopeToWrite = { ...result.envelope, i: b64uEncode(ivBody), c: b64uEncode(bodyCt) };
    if (result.envelope.m === "business" && _session.k1Version != null) {
      envelopeToWrite.k1Version = _session.k1Version;  // saveVault と同じく本体を開く K1 の版を刻む
    }
  }
  const writeResult = await writeEnvelope(
    envelopeToWrite, result.newOuterKeyBytes, result.newAppNameTag, _session.signingState,
    { expectedLatestTxId: _session.latestTxId, tier: _resolveCurrentTier() }  // sec-2026-07 報告3: 楽観ロック必須化（stale session からの credential-rotation 巻き戻し防止）
  );
  if (newEncryptedRecovery) {
    // その場で書き換える (app-main の state.vault も同じオブジェクト。 差し替えると次の保存で旧値に戻る)
    _session.vault.encryptedRecovery = newEncryptedRecovery;
  }
  if (_caseAMasterCopy !== undefined) {
    if (_caseAMasterCopy) _session.vault.encryptedMaster = _caseAMasterCopy; else delete _session.vault.encryptedMaster;
    _session.masterCopyPending = null;
  }
  _session.outerKeyBytes = result.newOuterKeyBytes;
  _session.appNameTag = result.newAppNameTag;
  _session.recoveryMaterial = newRMat;
  _session.recoverySecret = newRecovery;  // Phase 7.0w-AP
  // Phase 7.3-A.8 part 2c + A.9: changeRecovery 後の CryptoKey 再派生 + raw 破棄
  try {
    // appNameTag 用 RMatKey handle を新 rMat に差し替え (古い handle free、 stale 防止)。
    if (_session.rmat && typeof _session.rmat.free === "function") { try { _session.rmat.free(); } catch (_) {} }
    _session.rmat = await importRMatAsHandle(newRMat);
    // handle 化: outer 鍵を新 OuterKey handle に差し替え (古い handle は free、 stale 防止)。
    if (_session.outerKeyHandle && typeof _session.outerKeyHandle.free === "function") {
      try { _session.outerKeyHandle.free(); } catch (_) {}
    }
    _session.outerKeyHandle = await importOuterKeyAsHandle(result.newOuterKeyBytes);
    _session.outerKey = null;
    if (result.newOuterKeyBytes instanceof Uint8Array) result.newOuterKeyBytes.fill(0);
    _session.outerKeyBytes = null;
  } catch (e) { console.warn("[changeRecovery] outerKeyHandle re-derive failed:", e?.message); }
  _session.lastEnvelope = envelopeToWrite;
  _session.latestTxId = writeResult.txid;
  _recordWrittenTxId(writeResult.txid);  // Phase 7.1-AI
  writeMeta({
    appNameTag: result.newAppNameTag,
    credIdHash: _session.currentCredIdHash,
    credentialId: readMeta()?.credentialId,
    publicKeyHash: await hashPublicKey(_session.signingState.publicKeyRaw),
    latestTxId: writeResult.txid,
  });
  // Secret Scanning: 新 Recovery を登録 (旧 index は同一 pkHash なので削除される)。
  //   2026-11-20: 漏れの知らせは消さない (Case A では足りない。 知らせは Case B まで出し続ける)。
  await _registerRecoveryHash(newRecovery, _oldRecovery, _session.signingState);
  // 2026-11-08: 新しい目印も user.id の目印として登録 (この端末の Passkey は作り直しで新しい目印を持つ)。
  _registerUserIdTagOnce();
  _session.pendingPasskeyCleanup = _caseACleanup;   // 2026-11-21: この端末のパスキーの作り直しが保存できたら伝える
  // 2026-11-07: Case A でも outer 鍵と appNameTag は新 rMat から作り直される (上の writeEnvelope は
  //   新 outer 鍵で書く)。この端末の Passkey は user.id に旧 outer 鍵を持つため、パスワード＋Passkey では
  //   もう開けない (unlock_outer_failed_v7)。Case B と同じく、呼出側が
  //   addCredentialOnThisDevice(..., { replaceCredIdHash: oldCredIdHash }) で作り直す。
  //   _session.recoveryMaterial (= 新 rMat) は作り直しに使うので、ここでは消さない。
  return { newRecovery, txid: writeResult.txid, oldCredIdHash: _session.currentCredIdHash };
}

// ---------------------------------------------------------------------------
// 2026-11-20: 書き込みのあとの口座の移し替え (/api/vault/migrate) のやり直し (Case B と「全部入れ替える」。 八巻さん「頼む」)
//   新しい組で envelope を書いたあと、 移し替えが通らないと、 ドライブは新しい組で開けるのに口座 (残高・登録料・
//   latestVaultTxId・素早い解錠) が古い pkHash に残る。 移し替えには古い署名鍵が要り、 それはこのページの session にしか無い。
//   - 通信エラー・時間切れ・5xx / 429 / 408 は、 少し間を空けて自動でやり直す。
//   - 1 回目がサーバーで済んで返事だけ届かなかったときは、 2 回目が「同じ移し先へ移し済み」になる。 これは成功として扱う
//     (新しいサーバーは ok で返す。 古いサーバーは 410 already_migrated と移し先を返す)。
//   - それでも駄目なら、 新しい鍵 (MEK・署名鍵) と書いた結果を free せずに保留 (_pendingMigration) にし、 画面の
//     「続きをやる」 (resumePendingMigrationUI) で同じ古い signingState からやり直す。 通ったら、 いつもの切り替えを同じ順で行う。
//   - 保留の間は保存させない (古い鍵で書くと、 書き込み済みの新しい版と食い違う)。 ロックしたら保留は捨てる (古い鍵が無くなる)。
// ---------------------------------------------------------------------------
const _MIGRATE_RETRY_DELAYS_MS = [1500, 4000];
let _pendingMigration = null;

function _isTransientMigrateError(e) {
  const st = e?.status;
  if (typeof st !== "number") return true;   // 返事が無い (通信エラー・時間切れ)
  return st >= 500 || st === 429 || st === 408;
}

async function _migrateWithRetry(oldSigningState, newPublicKeyRaw, delaysMs = _MIGRATE_RETRY_DELAYS_MS) {
  const newPkHash = await hashPublicKey(newPublicKeyRaw);
  let lastErr = null;
  for (let i = 0; i <= delaysMs.length; i++) {
    if (i > 0) await new Promise((r) => setTimeout(r, delaysMs[i - 1]));
    try {
      return await migrateAccount(oldSigningState, newPublicKeyRaw);
    } catch (e) {
      if (e?.code === "already_migrated" && (e.migratedTo === newPkHash || String(e.message || "").includes(newPkHash))) {
        return { ok: true, alreadyMigrated: true };   // 前の 1 回で済んでいた (同じ移し先)
      }
      lastErr = e;
      if (!_isTransientMigrateError(e)) break;
    }
  }
  throw lastErr;
}

function _dropPendingMigration() {
  const p = _pendingMigration;
  _pendingMigration = null;
  if (p && typeof p.free === "function") { try { p.free(); } catch (_) {} }
}

function _assertNoPendingMigration() {
  if (!_pendingMigration) return;
  const err = new Error("口座の移し替えが終わっていません (「続きをやる」を押してください)");
  err.code = "migrate_pending";
  throw err;
}

// 保留を作る (呼び出し側はこのあと例外を投げる)。 phase:
//   "write_unknown" … 書き込みの返事が届かず、 書き込み済みかどうかを確かめられなかった (「確かめる」)
//   "migrate"       … 書き込み済み・口座の移し替え待ち (「続きをやる」)
//   ctx: { oldPkHash, newRMat, newPublicKeyRaw, writeResult, finish(writeResult), free(), decorate(err, stage) }
function _holdPending(kind, phase, err, ctx) {
  _dropPendingMigration();
  _pendingMigration = {
    ...ctx, kind, phase, session: _session, oldSigningState: _session.signingState,
    attempts: 1, lastCode: err?.code || (typeof err?.status === "number" && err.status ? String(err.status) : "network"),
  };
  try {
    err.pendingKind = kind;
    if (phase === "migrate") err.migratePending = true;
    if (phase === "write_unknown") err.writeUnknown = true;
  } catch (_) {}
}

/** 書き込み済み・口座の移し替え待ちか、 書き込みを確かめる待ちがあるか (画面用。 秘密は返さない)。
 *    { kind: "replace_all" | "case_b", phase: "migrate" | "write_unknown", attempts, lastCode } | null */
export function pendingMigrationStatus() {
  const p = _pendingMigration;
  return p ? { kind: p.kind, phase: p.phase, attempts: p.attempts, lastCode: p.lastCode } : null;
}

// 2026-11-20 (八巻さん「両方」 B): 書き込みの失敗が、 はっきりした拒否でないか (返事が無い・時間切れ・5xx・429・408)。
//   このときはサーバーで書き込みが済んで、 返事だけ届かなかったことがある。 409 version_conflict などは拒否 (書いていない)。
function _isIndefiniteWriteError(e) {
  const st = e?.status;
  if (typeof st !== "number" || st === 0) return true;
  return st >= 500 || st === 429 || st === 408;
}

// 古い pkHash の ?pk= の slots に、 新しい Recovery から作った目印 (App-Name) の版が載っているか。
//   載っていれば書き込み済み (目印は新しい Recovery から作る新しい値で、 ほかの書き込みでは載らない)。
//   { state: "landed", txid } / { state: "absent" } / { state: "unknown" } (確かめられなかった)
async function _probeWriteLanded(oldPkHash, newRMat) {
  const tags = new Set();
  try { tags.add(deriveAppNameTag(newRMat)?.value); } catch (_) {}
  try { tags.add(deriveAppNameTag(newRMat, null)?.value); } catch (_) {}
  try { for (const t of Object.values(deriveAllAppNameTags(newRMat, null) || {})) tags.add(t?.value); } catch (_) {}
  tags.delete(undefined); tags.delete(null);
  let r;
  try {
    r = await fetch(`/api/vault/latest?pk=${encodeURIComponent(oldPkHash)}`, { signal: AbortSignal.timeout(8000) });
  } catch (_) { return { state: "unknown" }; }
  if (r.status === 404) return { state: "absent" };
  if (!r.ok) return { state: "unknown" };
  let j = null;
  try { j = await r.json(); } catch (_) { j = null; }
  if (!j?.ok || !j.slots || typeof j.slots !== "object") return { state: "unknown" };
  for (const sl of Object.values(j.slots)) {
    if (sl && typeof sl.appName === "string" && tags.has(sl.appName) && typeof sl.txid === "string" && sl.txid) {
      return { state: "landed", txid: sl.txid };
    }
  }
  return { state: "absent" };
}

// 新しい版を書き、 口座を移し、 切り替える (Case B と「全部入れ替える」の共通の後半)。
//   write(): writeEnvelope を呼ぶ。 返事が無い・時間切れ・5xx などで失敗したら、 書き込み済みかを ?pk= で確かめる
//   (済んでいれば slots の txid で続ける / 確かめられなければ保留 "write_unknown" / 載っていなければ書いていない)。
async function _writeMigrateFinish(kind, ctx) {
  let writeResult;
  try {
    writeResult = await ctx.write();
  } catch (e) {
    if (!_isIndefiniteWriteError(e)) { ctx.free(); ctx.decorate(e, "before_write"); throw e; }
    const probe = await _probeWriteLanded(ctx.oldPkHash, ctx.newRMat);
    if (probe.state === "absent") { ctx.free(); ctx.decorate(e, "before_write"); throw e; }
    if (probe.state === "unknown") {
      _holdPending(kind, "write_unknown", e, ctx);
      ctx.decorate(e, "write_unknown");
      throw e;
    }
    console.warn("[" + kind + "] write response was lost, but the new version is on the account (" + probe.txid + ") — continuing");
    writeResult = { ok: true, txid: probe.txid, confirmedBy: "slots" };
  }
  return await _migrateThenFinish(kind, writeResult, ctx);
}

// 口座を移して (自動のやり直しつき) 切り替える。 移し替えが尽きたら保留 "migrate" にして投げる
async function _migrateThenFinish(kind, writeResult, ctx) {
  try {
    await _migrateWithRetry(_session.signingState, ctx.newPublicKeyRaw);
  } catch (e) {
    _holdPending(kind, "migrate", e, { ...ctx, writeResult });
    ctx.decorate(e, "migrate_pending");
    throw e;
  }
  return await ctx.finish(writeResult);
}

/**
 * 保留のやり直し (画面の「続きをやる」・「確かめる」)。 通ったら切り替えを済ませ、 元の関数と同じ結果を返す
 *   (全部入れ替える: replaceAllCredentialsUI の返り値 / Case B: reissueRecovery_caseB の返り値)。
 *   - phase "migrate": 同じ古い signingState で移し替えをやり直す。 通らなければ err.migratePending で投げる (保留は残る)。
 *   - phase "write_unknown": 書き込み済みかをもう一度確かめる。 済んでいれば移し替えへ進む (通らなければ保留 "migrate")。
 *       載っていなければ保留を捨て、 code "write_not_landed" (書いていない) で投げる。 まだ確かめられなければ
 *       err.writeUnknown で投げる (保留は残る)。
 */
export async function resumePendingMigrationUI() {
  const p = _pendingMigration;
  if (!p) { const e = new Error("no pending account move"); e.code = "no_pending_migration"; throw e; }
  if (!_session || _session !== p.session) {
    _dropPendingMigration();
    const e = new Error("the session changed — the account move can no longer be resumed here");
    e.code = "session_changed";
    throw e;
  }
  if (p.phase === "write_unknown") {
    const probe = await _probeWriteLanded(p.oldPkHash, p.newRMat);
    if (probe.state === "unknown") {
      p.attempts++;
      p.lastCode = "write_unknown";
      const e = new Error("still cannot tell whether the new version was written (no connection to the server)");
      e.code = "write_check_unknown";
      e.writeUnknown = true;
      e.pendingKind = p.kind;
      p.decorate(e, "write_unknown");
      throw e;
    }
    _pendingMigration = null;
    if (probe.state === "absent") {
      p.free();
      const e = new Error("the new version was not written");
      e.code = "write_not_landed";
      e.pendingKind = p.kind;
      p.decorate(e, "before_write");
      if (typeof p.onNotLanded === "function") {   // 2026-11-21: 作った新しいパスキー (全部入れ替える) を伝える
        try { e.passkeyCleanup = await p.onNotLanded(); } catch (x) { console.warn("[passkey-cleanup] not-landed signal failed:", x?.message || x); }
      }
      throw e;
    }
    return await _migrateThenFinish(p.kind, { ok: true, txid: probe.txid, confirmedBy: "slots" }, p);
  }
  try {
    await _migrateWithRetry(p.oldSigningState, p.newPublicKeyRaw, [1500]);
  } catch (e) {
    p.attempts++;
    p.lastCode = e?.code || (typeof e?.status === "number" && e.status ? String(e.status) : "network");
    try { e.migratePending = true; e.pendingKind = p.kind; } catch (_) {}
    p.decorate(e, "migrate_pending");
    throw e;
  }
  _pendingMigration = null;   // 新しい鍵は finish が session に入れる (free しない)
  return await p.finish(p.writeResult);
}

// ---------------------------------------------------------------------------
// 2026-11-20 (八巻さん「両方」 A): 口座の移し替えの許可証 (vault.migrationVoucher)。 仕組みは functions/_lib/migration-voucher.js。
//   書く前に、 古い署名鍵で「arpass-migrate-voucher-v1 \n 古い pkHash \n 新しい pkHash \n 日時」に署名し、 新しい版の本体に入れる。
//   ページを閉じて移し替えが済まなかったときは、 新しい組で開いて /api/balance が not_registered になったところで、
//   許可証を新しい鍵の署名で /api/vault/migrate-voucher に出して済ませる。 済んだら次の保存で本体から外す。
// ---------------------------------------------------------------------------
const MIGRATION_VOUCHER_PREFIX = "arpass-migrate-voucher-v1";   // functions/_lib/migration-voucher.js と同じ
let _voucherNotice = null;     // 画面に一度だけ知らせる ("done" | { failed: reason })
let _voucherRedeemP = null;    // 同時に何度も出さない

async function _makeMigrationVoucher(oldSigningState, newPublicKeyRaw) {
  const from = await hashPublicKey(oldSigningState.publicKeyRaw);
  const to = await hashPublicKey(newPublicKeyRaw);
  const at = new Date().toISOString();
  const sig = await signRequest(oldSigningState.signingPrivateKey, [MIGRATION_VOUCHER_PREFIX, from, to, at].join("\n"));
  return { migrationVoucher: { v: 1, from, to, at, sig } };
}

function _isNotRegistered(e) {
  return e?.status === 404 && e?.code === "not_registered";
}

async function _redeemMigrationVoucher(v) {
  if (_voucherRedeemP) return _voucherRedeemP;
  _voucherRedeemP = (async () => {
    const r = await signedFetch("/api/vault/migrate-voucher", "POST", { voucher: v }, _session.signingState, { timeoutMs: 20000 });
    const j = await r.json().catch(() => ({}));
    if (!r.ok || !j.ok) {
      const err = new Error(`migrate-voucher failed: ${j.error || r.status}`);
      err.status = r.status;
      if (j.code) err.code = j.code;
      err.voucherFailed = true;
      throw err;
    }
    return j;
  })();
  try { return await _voucherRedeemP; } finally { _voucherRedeemP = null; }
}

// /api/balance。 口座が見つからず (not_registered)、 開いた版に許可証があれば、 それを出して移し替えを済ませてから取り直す。
//   口座があって許可証の移し先が今の鍵なら、 移し替えは済んでいる (次の保存で許可証を外す)。
async function _getBalanceSettlingVoucher() {
  const v = _session?.vault?.migrationVoucher;
  try {
    const j = await getBalance(_session.signingState);
    if (v && !_session.voucherSettled) {
      try { if (v.to === await hashPublicKey(_session.signingState.publicKeyRaw)) _session.voucherSettled = true; } catch (_) {}
    }
    return j;
  } catch (e) {
    if (!_isNotRegistered(e) || !v || typeof v !== "object") throw e;
    try {
      await _redeemMigrationVoucher(v);
    } catch (e2) {
      _voucherNotice = { failed: e2?.code || e2?.message || "?" };
      throw e2;
    }
    if (_session) _session.voucherSettled = true;
    _voucherNotice = "done";
    invalidateBalanceCache();
    return await getBalance(_session.signingState);
  }
}

/** 許可証で移し替えを済ませた (または失敗した) ことを一度だけ返す (画面の知らせ用)。 "done" | { failed } | null */
export function takeMigrationVoucherNotice() {
  const n = _voucherNotice;
  _voucherNotice = null;
  return n;
}

export async function reissueRecovery_caseB(password, opts = {}) {
  if (!_session) throw new Error("locked — unlock first");
  if (!_session.lastEnvelope) throw new Error("session に直近 envelope がありません");
  if (!_session.currentCredIdHash) {
    throw new Error("この端末に Passkey がありません — Recovery + Passkey で unlock してください");
  }
  // Phase 7.2-B v2: Business mode (= corp 加入中) は case B (= MEK 一新) 未対応。
  //   理由: business real_MEK = HKDF(K1, K2) で、 K1 は admin が server 経由で管理、
  //   K2 は envelope の w.{a,b,c} に wrap 済。 case B (= 全 wrap 再生成 + 新 MEK で
  //   body 再暗号化) は K1/K2 split の意味論を破壊する (= K1 整合性を保ったまま K2 を
  //   rotate するか、 K1 ごと rotate するか、 設計選択が必要)。
  //   ユーザ救済としては case A (= Recovery のみ更新、 K2 据置) で十分。 元の Recovery が
  //   完全に invalidate されるためセキュリティ的にも問題なし (= AC wrap が再生成され、
  //   旧 Recovery では復号不能になる)。
  //   将来: K1 rotation + K2 rotation の combined 操作として実装予定 (post-launch)。
  if (_session.lastEnvelope?.m === "business" || _session.vault?.mode === "business") {
    const err = new Error("業務モードでは Recovery 全更新 (Case B) は未対応です。 通常の Recovery 再発行 (Case A) をご利用ください。 admin 経由で K1 rotation が必要な場合は K1 配布で個別対応してください。");
    err.code = "business_caseB_unsupported";
    throw err;
  }
  // 2026-11-13: 書き込めないなら、 パスキーを求める前に止める (epoch を上げない)
  await _assertCanWriteOrThrow();
  // 2026-11-19: アーカイブ (records.chunks) の確かめ。 v3 の chunk の中のファイル鍵は封をしたときの MEK のままなので、
  //   今の MEK でほどける記録を active に戻してから包み直す (それはパスキーの後、 下でその時点の vault に対して行う)。
  //   ここ (パスキーを求める前・epoch を上げる前) では確かめと利用者への確認だけをする:
  //   一時的に読めなければ止める (archive_transient、 少し待ってやり直す)。 開けない (lost) ・今は読めない (missing)
  //   アーカイブは、 確かめてから (opts.confirmUnreadableArchives) 進める。 答えが無ければやめる。
  const _archCheck = await _prepareArchivesForKeyChange(_session.vault, { markLostKeys: true });
  if (_archCheck.unreadable.length) {
    const ok = typeof opts.confirmUnreadableArchives === "function"
      ? (await opts.confirmUnreadableArchives(_archCheck.unreadable)) === true : false;
    if (!ok) {
      const err = new Error("Case B cancelled: some archives cannot be opened");
      err.code = "archive_unreadable_cancelled";
      err.archives = _archCheck.unreadable;
      throw err;
    }
  }
  const _archAgreed = new Set(_archCheck.unreadable.map((a) => a.id + "|" + a.kind));
  const { generateRecoverySecret } = await import("/lib/vault-crypto.js?v=0972c87e");
  const newRecovery = generateRecoverySecret();
  const newRMat = deriveRMat(newRecovery);
  const credIdHint = readMeta()?.credentialId ? b64uDecode(readMeta().credentialId) : null;
  const _caseBAuth = await authenticateWithPasskey(credIdHint);
  const { prfOutput } = _caseBAuth;
  // 2026-11-21: 作り直しのあとに伝える古いパスキー (書き込む前の一覧から控える)
  const _caseBCleanup = _caseCleanupPlan(_caseBAuth, _session.currentCredIdHash, _session.vault?.credentials);
  let oldMekForRotation = null;
  let result;
  let _caseBVault = null;
  try {
    // Stage 2 A-3: 旧 MEK は Master + Passkey (AB) で handle として開き直す。 新 MEK は
    //   changeRecovery_caseB が WASM 内で生成する。 新旧とも生 MEK を JS heap に出さない。
    oldMekForRotation = await _deriveTransientSecretHandle({ password, prfOutput, credIdHash: _session.currentCredIdHash });
    // 2026-11-19: パスキーを待つ間に vault が変わっている (記録の追加が終わるなど) ことがあるので、 その時点の
    //   _session.vault でもう一度準備する (読んだ chunk は手元の写しにある)。 1 回目に確かめていない問題が新しく
    //   出たら止める。 アーカイブで変えることが無ければ、 今までどおり _session.vault をそのまま渡す。
    const _arch = await _prepareArchivesForKeyChange(_session.vault, { markLostKeys: true });
    const _archNew = _arch.unreadable.filter((a) => !_archAgreed.has(a.id + "|" + a.kind));
    if (_archNew.length) {
      const err = new Error("archives changed while waiting for the passkey — try again");
      err.code = "archive_changed";
      err.archives = _archNew;
      throw err;
    }
    _caseBVault = _arch.changed ? _arch.vault : _session.vault;
    // 2026-11-09 素早い解錠 (設計書 §3.6): Case B は署名鍵 (pkHash) が変わるので、 古い鍵のうちに epoch を上げる。
    //   上げられなければ止める (fail-closed)。 /api/vault/migrate も epoch と一覧を新しい pkHash へ移す。
    await _quBumpEpochOrThrow("recovery_reissue");
    // 2026-10-27: newRecovery も渡し、vault 内の encryptedRecovery を新 Recovery・新 MEK で作り直す
    //   (渡していなかったため、旧 Recovery を旧 MEK で包んだものが残っていた)。
    // 2026-11-15: マスターの写しも新 MEK で作り直す (個人の通常モードで、 消した印が無いとき。 言語は今の写しから引き継ぐ)
    const _mcBase = _masterCopyBase();
    const _masterCopy = (_mcBase && _session.vault.masterCopyOff !== true)
      ? { lang: await _masterCopyLang(_mcBase) } : null;
    // 2026-11-20: 口座の移し替えの許可証 (新しい pkHash が決まってから、 古い署名鍵で署名して本体に入れる)
    result = await changeRecovery_caseB(
      _session.lastEnvelope, oldMekForRotation, _caseBVault, password,
      _session.currentCredIdHash, prfOutput, newRMat, newRecovery, _masterCopy,
      { addToVault: (newPkRaw) => _makeMigrationVoucher(_session.signingState, newPkRaw) },
    );
  } finally {
    try { oldMekForRotation?.free(); } catch (_) {}
    _wipePrf(prfOutput);   // PRF はここで使い終わり (2026-11-13)
  }
  const _freeNewKeys = () => {
    for (const h of [result.newMekKey, result.newMekHkdfKey, result.newSigningKey?.handle]) {
      if (h && typeof h.free === "function") { try { h.free(); } catch (_) {} }
    }
  };
  try { result.oldSigningKey?.handle?.free?.(); } catch (_) {}   // 古い署名鍵は session のものを使う
  const oldPkHash = await hashPublicKey(_session.signingState.publicKeyRaw);
  // 2026-11-20: 書き込み → 口座の移し替え → 切り替え。 書き込みの返事が無ければ書き込み済みかを確かめ (B)、
  //   移し替えが通らなければ保留にして画面の「続きをやる」でやり直す。 新しい Recovery は、 書き込み済みか分からない・
  //   移し替え待ちのとき err.newRecovery で渡す (新しい版を開くのに要るので、 画面はすぐ見せて保存してもらう)。
  return await _writeMigrateFinish("case_b", {
    // 旧 signingState で書き込み (まだ credit 課金は旧アカウントで)。 sec-2026-07 報告3: 楽観ロック必須化
    write: () => writeEnvelope(
      result.envelope, result.newOuterKeyBytes, result.newAppNameTag, _session.signingState,
      { expectedLatestTxId: _session.latestTxId, tier: _resolveCurrentTier() }
    ),
    oldPkHash,
    newRMat,
    newPublicKeyRaw: result.newSigningKey.publicKeyRaw,
    finish: async (writeResult) => {
      const r = await _finishCaseB(result, writeResult, newRMat, newRecovery);
      _session.pendingPasskeyCleanup = _caseBCleanup;   // 2026-11-21: この端末のパスキーの作り直しが保存できたら伝える
      return r;
    },
    free: _freeNewKeys,
    decorate: (e, stage) => {
      try {
        e.caseBStage = stage;
        if (stage === "write_unknown" || stage === "migrate_pending") e.newRecovery = newRecovery;
      } catch (_) {}
    },
  });
}

// Case B の切り替え (移し替えが済んだあと。 「続きをやる」からも呼ぶ)
async function _finishCaseB(result, writeResult, newRMat, newRecovery) {
  const oldCredIdHash = _session.currentCredIdHash;   // この端末のパスキー (Case B では変えない。 呼出側が作り直す)
  // 新 identity に切替。 旧実装は _session.mek = 生の新 MEK を置き、 mekKey は旧 MEK の
  //   handle のままだった (= Case B 後の保存が旧 MEK で本体を暗号化し、 次回解錠で開けない)。
  const newSigningState = {
    signingPrivateKey: result.newSigningKey.handle,
    signingPublicKey: null,
    publicKeyRaw: result.newSigningKey.publicKeyRaw,
    publicKeyJwk: result.newSigningKey.publicKeyJwk ?? null,
  };
  for (const h of [_session.mekKey, _session.mekHkdfKey]) {
    if (h && typeof h.free === "function") { try { h.free(); } catch (_) {} }
  }
  _session.mekKey = result.newMekKey;
  _session.mekHkdfKey = result.newMekHkdfKey;
  // session の vault を書き込んだ内容 (包み直し済み) に揃える。画面側 (app-main の state.vault) が
  //   同じオブジェクトを参照しているので、差し替えずに中身を入れ替える。
  for (const k of Object.keys(_session.vault)) {
    if (!(k in result.vault)) delete _session.vault[k];
  }
  Object.assign(_session.vault, result.vault);
  _session.archive = null;             // 2026-11-19: アーカイブの控えは読み直す (v3 は active に戻した)
  _session.masterCopyPending = null;   // 旧 MEK で包んだ値は使えない
  _session.outerKeyBytes = result.newOuterKeyBytes;
  _session.appNameTag = result.newAppNameTag;
  _session.recoveryMaterial = newRMat;
  // Phase 7.3-A.8 part 2c + A.9: changeRecovery_caseB 後の CryptoKey 再派生 + raw 破棄
  try {
    if (_session.rmat && typeof _session.rmat.free === "function") { try { _session.rmat.free(); } catch (_) {} }
    _session.rmat = await importRMatAsHandle(newRMat);  // appNameTag 用 RMatKey handle 差し替え
    if (_session.outerKeyHandle && typeof _session.outerKeyHandle.free === "function") {
      try { _session.outerKeyHandle.free(); } catch (_) {}
    }
    _session.outerKeyHandle = await importOuterKeyAsHandle(result.newOuterKeyBytes);
    _session.outerKey = null;
    if (result.newOuterKeyBytes instanceof Uint8Array) result.newOuterKeyBytes.fill(0);
    _session.outerKeyBytes = null;
  } catch (e) { console.warn("[changeRecovery_caseB] outerKeyHandle re-derive failed:", e?.message); }
  _session.recoverySecret = newRecovery;  // Phase 7.0w-AP
  // (outer 鍵 / rMatHkdfKey の再派生は直前のブロックで outerKeyHandle として実施済 — 重複撤去)
  _session.signingState = newSigningState;
  _session.lastEnvelope = result.envelope;
  _session.latestTxId = writeResult.txid;
  _recordWrittenTxId(writeResult.txid);  // Phase 7.1-AI
  writeMeta({
    appNameTag: result.newAppNameTag,
    credIdHash: _session.currentCredIdHash,
    credentialId: readMeta()?.credentialId,
    publicKeyHash: await hashPublicKey(newSigningState.publicKeyRaw),
    latestTxId: writeResult.txid,
  });
  // Secret Scanning: 新アカウント (新 pkHash) で新 Recovery を登録。
  await _registerRecoveryHash(newRecovery, null, _session.signingState);
  // 2026-11-20: Case B で新しいアカウント (pkHash) になったので、 漏れの知らせは出さない (新しい鍵には知らせが無い)
  _session.leakNotice = null;
  _session.voucherSettled = true;   // 移し替えは済んだ (許可証は次の保存で本体から外す)
  // 2026-11-08: 新しい目印も user.id の目印として登録 (この端末の Passkey は作り直しで新しい目印を持つ)。
  _registerUserIdTagOnce();
  // oldCredIdHash: この端末の Passkey は user.id に旧 outer 鍵を持つため、パスワード＋Passkey では
  //   もう開けない。呼出側は addCredentialOnThisDevice(..., { replaceCredIdHash: oldCredIdHash }) で作り直す。
  return { newRecovery, txid: writeResult.txid, oldCredIdHash, rewrapCounts: result.rewrapCounts };
}

// ---------------------------------------------------------------------------
// 2026-11-20: 「全部入れ替える」 (個人のドライブ)。 Case B とマスターの変更と、 この端末の新しいパスキーを 1 つにまとめる。
//   過去の版を開くには、 当時の 3 つのうち 2 つ (古いマスター・古い Recovery・古いパスキー) が要る。 今の Case B はマスターを
//   変えないので、 漏れた Recovery と今のマスターで作り直す前の版が全部開く。 全部を入れ替え、 古いパスキーを消し、 古い紙を
//   捨てれば、 過去の版には「もう使わない古いマスター + 古い Recovery」の組しか残らない。
//
// 順番 (途中で失敗しても、 古い組か新しい組のどちらかで必ず開ける):
//   0. 画面が新しいマスター (ダイスの言葉) と新しい Recovery (newReplacementRecovery) を見せ、 保存の確認を済ませてから呼ぶ。
//   1. 書き込めるか・アーカイブの確かめ (パスキーを求める前)。
//   2. 今のパスキー + 今のマスターで今の版を開き直す (今の MEK を AB で取る = 本人の確かめ)。
//   3. その時点の vault でアーカイブの準備をもう一度 (Case B と同じ)。
//   4. 新しい Recovery と新しいマスターから user.id (v8) を作り、 この端末で新しいパスキーを作る。
//      (ここで失敗しても何も書いていない。 古い組のまま)
//   5. 素早い解錠の epoch を上げる (fail-closed。 古い登録は全部使えなくなる。 端末ごとに登録し直す)。
//   6. 新しい envelope を 1 つ作り (replaceAllKeys)、 古いアカウントの署名で 1 回書く。 アカウントを移す (残高・素早い解錠)。
//      書いたあとに失敗しても、 新しい組 (新マスター + 新 Recovery / 新パスキー) で開ける。
//   7. session を新しい鍵に切り替え、 Secret Scanning の照合の印・userid-tag・自動入力を登録し直す。
// ---------------------------------------------------------------------------

/** 「全部入れ替える」の新しい Recovery (画面が先に見せて保存してもらう)。 まだどこにも書かない。 */
export async function newReplacementRecovery() {
  const { generateRecoverySecret } = await import("/lib/vault-crypto.js?v=0972c87e");
  return generateRecoverySecret();
}

/** このドライブで「全部入れ替える」が使えるか (個人の通常モードだけ。 ビジネス・管理者・YubiKey 専用は使わない)。 */
export function canReplaceAllCredentials() {
  if (!_session?.vault || !_session.lastEnvelope) return false;
  if (readMeta()?.mode === "hwkey") return false;
  const m = _session.lastEnvelope.m;
  if (m === "business" || m === "hwkey") return false;
  if (_session.k2Handle) return false;
  return (_session.vault.mode ?? "personal") === "personal";
}

/**
 * @param {string} currentPassword  今のマスター
 * @param {string} newPassword      新しいマスター (画面で書き留めて確かめたもの)
 * @param {string} newRecovery      newReplacementRecovery で作り、 画面で保存してもらったもの
 * @param {object} [opts]  { masterLang, keepMaster, confirmUnreadableArchives, onFollowup, onFollowupDone, deviceName }
 *   keepMaster: true のときは「今のマスターのまま」 (2026-11-20 八巻さん「足して」)。 newPassword は currentPassword と
 *     同じでなければならない。 MEK・Recovery・パスキーは新しくし、 マスターだけ同じ (新しい salt で包み直す)。
 *     古い Recovery を焼き、 古いパスキーを消せば、 マスターだけでは過去の版は開かない。
 * @returns {Promise<{txid, oldPasskeys: Array, oldCredentialId: string|null, oldCredIdHash: string, oldUserHandle: string|null,
 *                    newCredentialId: string, newUserHandle: string, rewrapCounts}>}
 */
export async function replaceAllCredentialsUI(currentPassword, newPassword, newRecovery, opts = {}) {
  if (!_session) throw new Error("locked — unlock first");
  if (!canReplaceAllCredentials()) {
    const err = new Error("「全部入れ替える」は個人のドライブだけで使えます");
    err.code = "replace_all_unsupported";
    throw err;
  }
  if (!currentPassword || !newPassword) throw new Error("master required");
  const keepMaster = opts.keepMaster === true;
  if (keepMaster && newPassword !== currentPassword) {
    const err = new Error("「今のマスターパスワードのまま」では、 新しいマスターパスワードに今のマスターパスワードを渡してください");
    err.code = "keep_master_mismatch";
    throw err;
  }
  if (!keepMaster && newPassword === currentPassword) {
    const err = new Error("新しいマスターパスワードは今のマスターパスワードと違うものにしてください");
    err.code = "same_master";
    throw err;
  }
  if (typeof newRecovery !== "string" || !newRecovery) throw new Error("new Recovery required");
  // 1) 書き込めるか・アーカイブ (パスキーを求める前)
  await _assertCanWriteOrThrow();
  const _archCheck = await _prepareArchivesForKeyChange(_session.vault, { markLostKeys: true });
  if (_archCheck.unreadable.length) {
    const ok = typeof opts.confirmUnreadableArchives === "function"
      ? (await opts.confirmUnreadableArchives(_archCheck.unreadable)) === true : false;
    if (!ok) {
      const err = new Error("cancelled: some archives cannot be opened");
      err.code = "archive_unreadable_cancelled";
      err.archives = _archCheck.unreadable;
      throw err;
    }
  }
  const _archAgreed = new Set(_archCheck.unreadable.map((a) => a.id + "|" + a.kind));
  // 入れ替えたあとの案内に出す、 古いパスキーの一覧 (名前と保管場所)
  const oldPasskeys = (Array.isArray(_session.vault.credentials) ? _session.vault.credentials : [])
    .map((c) => ({ credIdHash: c?.credIdHash ?? null, name: c?.name ?? null, addedAt: c?.addedAt ?? null, store: c?.store ?? null,
      ...(typeof c?.credentialId === "string" && c.credentialId ? { credentialId: c.credentialId } : {}) }));
  const oldCredentialId = readMeta()?.credentialId ?? null;   // この端末の古いパスキー (b64url)
  const oldCredIdHash = _session.currentCredIdHash;

  // 今の組で本人を確かめる: パスキーで開いた端末は 今のマスター + 今のパスキー (AB)。 パスキーなしで開いた
  //   (マスター + Recovery) 端末は 今のマスター + 今の Recovery (AC。 Recovery はセッションか vault の写しから)
  let oldAuth = null, oldRMat = null;
  if (_session.currentCredIdHash) {
    const credIdHint = oldCredentialId ? b64uDecode(oldCredentialId) : null;
    oldAuth = await authenticateWithPasskey(credIdHint);
  } else {
    let rs = typeof _session.recoverySecret === "string" ? _session.recoverySecret : null;
    if (!rs) { try { rs = await getDecryptedRecoveryFromVault(); } catch (_) { rs = null; } }
    if (!rs) {
      const err = new Error("この端末にはパスキーが無く、 今の Recovery も取り出せません");
      err.code = "replace_all_needs_passkey";
      err.replaceAllStage = "before_passkey";
      throw err;
    }
    oldRMat = deriveRMat(rs);
  }
  const oldUserHandle = oldAuth?.userHandle ? b64uEncode(oldAuth.userHandle) : null;
  let oldMek = null, newPrf = null, result = null, prfKeep = null;
  let created = null;
  // 失敗したときの段階 (画面の案内を分ける): before_passkey = 何も変わっていない / passkey_created = 保管場所に
  //   新しいパスキーだけができた (ドライブは今のまま) / written = 新しい組で書き込んだ (そのあとの手続きが失敗)
  let stage = "before_passkey";
  try {
    // 2) 今のマスター + 今のパスキーで今の MEK を取る (本人の確かめ。 違えばここで止まる)
    oldMek = oldAuth
      ? await _deriveTransientSecretHandle({ password: currentPassword, prfOutput: oldAuth.prfOutput, credIdHash: _session.currentCredIdHash })
      : await _deriveTransientSecretHandle({ password: currentPassword, recoveryMaterial: oldRMat });
    if (oldAuth) _wipePrf(oldAuth.prfOutput);
    if (oldRMat) { oldRMat.fill(0); oldRMat = null; }
    // 3) その時点の vault でアーカイブの準備をもう一度
    const _arch = await _prepareArchivesForKeyChange(_session.vault, { markLostKeys: true });
    const _archNew = _arch.unreadable.filter((a) => !_archAgreed.has(a.id + "|" + a.kind));
    if (_archNew.length) {
      const err = new Error("archives changed while waiting for the passkey — try again");
      err.code = "archive_changed";
      err.archives = _archNew;
      throw err;
    }
    // 4) 新しいパスキー (user.id は新しい Recovery と新しいマスターから)
    const newRMat = deriveRMat(newRecovery);
    const newTag = deriveAppNameTag(newRMat);
    const newUserId = await encodeUserIdV8(newTag, deriveOuterKeyBytes(newRMat), newPassword);
    const deviceName = opts.deviceName || "Arpass";
    created = await createPasskey(newUserId, deviceName, {
      requireResidentKey: true,
      ..._followupOpts(opts),
    });
    newPrf = created.prfOutput;
    stage = "passkey_created";
    const newCredIdHash = await credentialIdToHash(created.credentialId);
    // 5) 素早い解錠の epoch を上げる (古い登録は全部使えなくなる)
    await _quBumpEpochOrThrow("recovery_reissue");
    // 6) 新しい envelope (中身は引き継ぐ。 登録されている端末は新しいパスキーだけ)
    const baseVault = _arch.changed ? _arch.vault : _session.vault;
    const vaultForNew = { ...baseVault, credentials: [{
      credIdHash: newCredIdHash, credentialId: b64uEncode(created.credentialId), name: deviceName, addedAt: new Date().toISOString(),
      ...(created.store ? { store: created.store } : {}),
    }] };
    // マスターの写しは新しい MEK で作り直す (消していれば入れない)。 今のマスターのままなら、 言語は今の写しから引き継ぐ
    let _copyLang = opts.masterLang ?? null;
    if (keepMaster && _copyLang == null && _session.vault.encryptedMaster) {
      try {
        const d = await decryptMasterWithMek(_session.vault.encryptedMaster, oldMek);
        if (d?.master === currentPassword) _copyLang = d.lang ?? null;
      } catch (_) { /* 読めない写しの言語は引き継がない */ }
    }
    const _masterCopy = (_session.vault.masterCopyOff !== true && _masterCopyEligible()) ? { lang: _copyLang } : null;
    result = await replaceAllKeys(vaultForNew, oldMek, newPassword, newRMat, newRecovery, newCredIdHash, newPrf, {
      masterCopy: _masterCopy,
      // 2026-11-20: 口座の移し替えの許可証 (新しい pkHash が決まってから、 古い署名鍵で署名して本体に入れる)
      addToVault: (newPkRaw) => _makeMigrationVoucher(_session.signingState, newPkRaw),
    });
    const _freeNewKeys = () => {
      for (const h of [result.newMekKey, result.newMekHkdfKey, result.newSigningKey?.handle]) {
        if (h && typeof h.free === "function") { try { h.free(); } catch (_) {} }
      }
    };
    try { result.oldSigningKey?.handle?.free?.(); } catch (_) {}   // 古い署名鍵は session のものを使う (こちらは捨てる)
    const oldPkHash = await hashPublicKey(_session.signingState.publicKeyRaw);
    prfKeep = newPrf instanceof Uint8Array ? newPrf.slice() : null;   // 自動入力の登録に使う (保留から続けたときも)
    // 7) session を新しい鍵に切り替える (Case B と同じ。 移し替えが済んだあと。 「続きをやる」からも呼ぶ)
    const _finish = async (writeResult) => {
      stage = "written";
      const newSigningState = {
        signingPrivateKey: result.newSigningKey.handle,
        signingPublicKey: null,
        publicKeyRaw: result.newSigningKey.publicKeyRaw,
        publicKeyJwk: result.newSigningKey.publicKeyJwk ?? null,
      };
      for (const h of [_session.mekKey, _session.mekHkdfKey]) {
        if (h && typeof h.free === "function") { try { h.free(); } catch (_) {} }
      }
      _session.mekKey = result.newMekKey;
      _session.mekHkdfKey = result.newMekHkdfKey;
      for (const k of Object.keys(_session.vault)) {
        if (!(k in result.vault)) delete _session.vault[k];
      }
      Object.assign(_session.vault, result.vault);
      _session.archive = null;
      _session.masterCopyPending = null;
      _session.recoveryMaterial = newRMat;
      try {
        if (_session.rmat && typeof _session.rmat.free === "function") { try { _session.rmat.free(); } catch (_) {} }
        _session.rmat = await importRMatAsHandle(newRMat);
        if (_session.outerKeyHandle && typeof _session.outerKeyHandle.free === "function") {
          try { _session.outerKeyHandle.free(); } catch (_) {}
        }
        _session.outerKeyHandle = await importOuterKeyAsHandle(result.newOuterKeyBytes);
        _session.outerKey = null;
        if (result.newOuterKeyBytes instanceof Uint8Array) result.newOuterKeyBytes.fill(0);
        _session.outerKeyBytes = null;
      } catch (e) { console.warn("[replace-all] outerKeyHandle re-derive failed:", e?.message); }
      _session.appNameTag = result.newAppNameTag;
      _session.recoverySecret = newRecovery;
      _session.signingState = newSigningState;
      _session.lastEnvelope = result.envelope;
      _session.latestTxId = writeResult.txid;
      _session.currentCredIdHash = newCredIdHash;
      _session.currentCredentialId = created.credentialId;
      _recordWrittenTxId(writeResult.txid);
      writeMeta({
        appNameTag: result.newAppNameTag,
        credIdHash: newCredIdHash,
        credentialId: b64uEncode(created.credentialId),
        publicKeyHash: await hashPublicKey(newSigningState.publicKeyRaw),
        latestTxId: writeResult.txid,
      });
      // 保存場所の tier つきの目印 (currentAppNameTag) は古い Recovery から作ったものなので捨て、 新しい Recovery から作り直す
      //   (残すと、 このあとの保存が古い目印で書かれる)。
      _session.currentAppNameTag = null;
      try { await refreshTierQualifier(); } catch (e) { console.warn("[replace-all] tier tag refresh failed:", e?.message); }
      stage = "done";
      _session.voucherSettled = true;   // 移し替えは済んだ (許可証は次の保存で本体から外す)
      _session.leakNotice = null;   // 新しいアカウント (pkHash) には漏れの知らせが無い
      // ここから先は切り替えたあとの登録だけ。 失敗しても入れ替えは終わっているので、 投げない
      try { await _registerRecoveryHash(newRecovery, null, _session.signingState); } catch (e) { console.warn("[replace-all] recovery hash register failed:", e?.message || e); }
      try { _registerUserIdTagOnce(); } catch (e) { console.warn("[replace-all] userid-tag register failed:", e?.message || e); }
      try { _provisionAutofillForNewPasskey({ prfOutput: prfKeep, userHandle: newUserId, credIdHash: newCredIdHash, credentialId: created.credentialId }); } catch (e) { console.warn("[replace-all] autofill provision failed:", e?.message || e); }
      if (prfKeep) prfKeep.fill(0);
      try { registerIosAutofillIdentities(_session.vault); } catch (_) {}
      return {
        txid: writeResult.txid,
        oldPasskeys,
        oldCredentialId,
        oldCredIdHash,
        oldUserHandle,
        newCredentialId: b64uEncode(created.credentialId),
        newUserHandle: b64uEncode(newUserId),
        keptMaster: keepMaster,
        rewrapCounts: result.rewrapCounts,
      };
    };   // _finish
    // 6b) 書き込み → 口座の移し替え → 切り替え (Case B と共通)。 書き込みの返事が無ければ書き込み済みかを確かめ、
    //   移し替えが通らなければ新しい鍵を残したまま保留にし、 画面の「続きをやる」・「確かめる」でやり直す
    return await _writeMigrateFinish("replace_all", {
      write: () => writeEnvelope(
        result.envelope, result.newOuterKeyBytes, result.newAppNameTag, _session.signingState,
        { expectedLatestTxId: _session.latestTxId, tier: _resolveCurrentTier() },
      ),
      oldPkHash,
      newRMat,
      newPublicKeyRaw: result.newSigningKey.publicKeyRaw,
      finish: _finish,
      free: () => { _freeNewKeys(); if (prfKeep) prfKeep.fill(0); },
      decorate: (e, st) => { stage = st === "before_write" ? "passkey_created" : st; try { e.replaceAllStage = stage; } catch (_) {} },
      // 2026-11-21: 「確かめる」で書いていないと分かった。 作った新しいパスキーはドライブでは使わないので伝える
      onNotLanded: () => signalOldPasskeysGone({ oldCredentialIds: [b64uEncode(created.credentialId)] }),
    });
  } catch (e) {
    if (e && typeof e === "object" && !e.replaceAllStage) {
      try { e.replaceAllStage = stage; } catch (_) {}
    }
    // 2026-11-21: 新しいパスキーを作ったあと、 書く前に止まった・書いていないと分かった (passkey_created)。 新しいパスキーは
    //   ドライブでは使わないので伝える。 書いたか分からない (write_unknown)・書いた (migrate_pending 以降) ときは伝えない
    if (stage === "passkey_created" && created?.credentialId) await _signalOrphanPasskey(e, created.credentialId);
    throw e;
  } finally {
    try { oldMek?.free(); } catch (_) {}
    if (oldAuth) _wipePrf(oldAuth.prfOutput);
    if (oldRMat) oldRMat.fill(0);
    _wipePrf(newPrf);
  }
}

/**
 * 使えなくなったパスキーを消すよう、 パスワードマネージャーに伝える (WebAuthn の Signal API)。 使えるときだけ呼ぶ。
 *   2026-11-20 「全部入れ替える」から。 2026-11-21 マスターの変更・Recovery の作り直し・端末を外したとき・パスキーを
 *   作ったあとで止まった操作にも広げた (八巻さん「片付けるようにして」。 Android の Google パスワードマネージャーに
 *   staging.arpass.io のパスキーが 127 個溜まり、 「別の Passkey で開錠する」の選ぶ画面が TransactionTooLarge で落ちた)。
 *   - signalUnknownCredential: 伝える credential ID (b64url) ごとに 1 回
 *   - signalAllAcceptedCredentials: 古い user.id (b64url) には使えるパスキーが 1 つも無い、 と伝える (v8 の user.id は
 *     パスキーごとに違うので、 そのパスキーだけに効く)
 *   呼ぶ側は、 書き込み (と口座の移し替え) が済んで新しい組で開けると決まったあとだけ呼ぶ。 念のためここでも、
 *   新しいパスキー・残すもの (keep*)・この端末で今使っているパスキー (meta と session の credentialId) は送らない。
 *   1 回ごとに時間を区切る (iOS 26.0〜26.1 の Safari は signalAllAcceptedCredentials の約束が返らないことがある。
 *   消すことはする)。 区切りまで返らなかったものも、 伝えたものとして数える。 効くかどうかはパスワードマネージャー次第
 *   (Google パスワードマネージャーは消さずに隠す)。 画面は、 伝えられなかったときに手で消す案内を出す。
 * @returns {Promise<{supported: {unknown: boolean, allAccepted: boolean}, sent: {unknown: number, allAccepted: number}}>}
 */
const _SIGNAL_TIMEOUT_MS = 3000;
function _signalWithDeadline(fn) {
  let timer = null;
  return Promise.race([
    Promise.resolve().then(fn).then(() => "ok"),
    new Promise((resolve) => { timer = setTimeout(() => resolve("timeout"), _SIGNAL_TIMEOUT_MS); }),
  ]).finally(() => { if (timer) clearTimeout(timer); });
}
function _passkeyIdsInUse() {
  const ids = new Set();
  try { const m = readMeta()?.credentialId; if (m) ids.add(m); } catch (_) {}
  try { if (_session?.currentCredentialId instanceof Uint8Array) ids.add(b64uEncode(_session.currentCredentialId)); } catch (_) {}
  return ids;
}
export async function signalOldPasskeysGone({
  oldCredentialIds = [], oldUserHandles = [], newCredentialId = null, newUserHandle = null,
  keepCredentialIds = [], keepUserHandles = [],
} = {}) {
  const PKC = globalThis.PublicKeyCredential;
  const supported = {
    unknown: typeof PKC?.signalUnknownCredential === "function",
    allAccepted: typeof PKC?.signalAllAcceptedCredentials === "function",
  };
  const sent = { unknown: 0, allAccepted: 0 };
  const keepIds = _passkeyIdsInUse();
  for (const k of [newCredentialId, ...keepCredentialIds]) if (k) keepIds.add(k);
  const keepUh = new Set([newUserHandle, ...keepUserHandles].filter(Boolean));
  if (supported.unknown) {
    for (const id of new Set(oldCredentialIds.filter((x) => typeof x === "string" && x))) {
      if (keepIds.has(id)) continue;
      try {
        await _signalWithDeadline(() => PKC.signalUnknownCredential({ rpId: RP_ID, credentialId: id }));
        sent.unknown++;
      } catch (e) { console.warn("[passkey-cleanup] signalUnknownCredential failed:", e?.message || e); }
    }
  }
  if (supported.allAccepted) {
    for (const uh of new Set(oldUserHandles.filter((x) => typeof x === "string" && x))) {
      if (keepUh.has(uh)) continue;
      try {
        await _signalWithDeadline(() => PKC.signalAllAcceptedCredentials({ rpId: RP_ID, userId: uh, allAcceptedCredentialIds: [] }));
        sent.allAccepted++;
      } catch (e) { console.warn("[passkey-cleanup] signalAllAcceptedCredentials failed:", e?.message || e); }
    }
  }
  return { supported, sent };
}

// 登録されている端末の一覧の行に残した credential ID (b64url、 2026-11-21〜)。 前の行には無い (伝えられない)。
function _rowCredentialIds(rows, exceptCredIdHash = null) {
  return (Array.isArray(rows) ? rows : [])
    .filter((c) => c && typeof c.credentialId === "string" && c.credentialId && (c.credIdHash || c.id) !== exceptCredIdHash)
    .map((c) => c.credentialId);
}

// パスキーを作ったあとで止まった (ドライブでは使わない) とき、 そのパスキーを伝え、 結果を err.passkeyCleanup に付ける
async function _signalOrphanPasskey(err, credentialId) {
  if (!credentialId || !err || typeof err !== "object" || err.passkeyCleanup) return err;
  try {
    const id = credentialId instanceof Uint8Array ? b64uEncode(credentialId) : String(credentialId);
    err.passkeyCleanup = await signalOldPasskeysGone({ oldCredentialIds: [id] });
  } catch (e) { console.warn("[passkey-cleanup] orphan signal failed:", e?.message || e); }
  return err;
}

// Recovery の作り直し (Case A / B) で使えなくなるパスキーを控える。 伝えるのは、 この端末のパスキーの作り直し
//   (addCredentialOnThisDevice の replaceCredIdHash) が保存できたあと (それまでは、 この端末の古いパスキーは
//   新しい Recovery と組めば開ける)。 ほかの端末のパスキーは、 外側の鍵と Recovery が変わったので、 どの組でも
//   最新の版を開けない (行に credential ID が残っているものだけ伝えられる)。
function _caseCleanupPlan(auth, forCredIdHash, rows) {
  const list = Array.isArray(rows) ? rows : [];
  const hasId = (c) => typeof c?.credentialId === "string" && !!c.credentialId;
  const others = list.filter((c) => c && (c.credIdHash || c.id) !== forCredIdHash);
  const thisId = auth?.credentialId instanceof Uint8Array ? b64uEncode(auth.credentialId) : (readMeta()?.credentialId ?? null);
  return {
    forCredIdHash,
    credentialIds: [thisId, ..._rowCredentialIds(list, forCredIdHash)].filter(Boolean),
    userHandles: auth?.userHandle instanceof Uint8Array ? [b64uEncode(auth.userHandle)] : [],
    others: { withId: others.filter(hasId).length, withoutId: others.filter((c) => !hasId(c)).length },
  };
}

// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// Phase 7.0e: Records (電子書類) — 単発 record の作成 / 取得 / 削除
// ---------------------------------------------------------------------------
//
// LSM-style schema (vault.records = {active, chunks, corrections, tombstones}) の
// active のみを操作する MVP API。chunk overflow は Phase 7.0i で実装。

/**
 * Phase 7.0e: 新規 record を作成。
 *   1. ファイル本体を BEK で encrypt → Arweave に書込み
 *   2. BEK を MEK で wrap → vault.records.active に push
 *   3. vault を save (server に書込み)
 *
 * @param {Object} input
 * @param {Uint8Array} input.fileBytes  ファイル本体 (raw bytes)
 * @param {string} input.mimeType        e.g. "application/pdf"
 * @param {string} input.type            "receipt" | "invoice" | "contract" | "medical" | "custom"
 * @param {string} input.date            ISO date "2026-05-09" (取引年月日)
 * @param {number} [input.amount]        金額 (任意、contract 等は不要)
 * @param {string} [input.currency]      "USD" | "JPY" | ...
 * @param {string} [input.counterparty]  取引先 (法律必須)
 * @param {string} [input.description]   備考
 * @param {string[]} [input.tags]
 * @returns {Promise<{record, latestTxId, fileTxId}>}
 */
/**
 * Phase 7.2-B v2.4: 指定 version の real_MEK を取得する (= 過去 K1 で wrap された records を読むため)。
 * - version 未指定 or current と一致 → _session.mekKey (= 現行 real_MEK の handle)
 * - 旧 version → /api/corp/fetch-enc-k1?version=N で取得、 emp_priv で ECIES unwrap、
 *   HKDF(old K1, K2) で old real_MEK 派生、 session cache に保存
 * - server に該当 version が無ければ admin に restore-k1 依頼を促すエラー
 *
 * @param {number|null} k1Version
 * @returns {Promise<object>}  real_MEK の MekKey handle (caller は free しない、 session cache 共有)
 */
async function _getRealMekForVersion(k1Version) {
  // Stage 2 A-3: 返り値は MekKey handle のみ (旧実装は personal / business 現行 version で
  //   _session.mek = handle 化後は常に null を返していた)。
  if (!_session) throw new Error("locked");
  if (currentVaultMode() !== "business") return _session.mekKey ?? null;
  // current version (or version 未指定 = legacy 互換) → 現行 real_MEK
  const curVer = _session.k1Version ?? 1;
  if (k1Version == null || k1Version === curVer) return _session.mekKey ?? null;
  // 旧 version → cache 参照、 無ければ fetch
  if (!_session._oldRealMekCache) _session._oldRealMekCache = new Map();
  if (_session._oldRealMekCache.has(k1Version)) return _session._oldRealMekCache.get(k1Version);
  // #3後続: old K1 fetch には K2 handle + emp_priv (handle 優先、 CryptoKey fallback) が必要。
  if (!_session.k2Handle || (!_session.empPrivHandle && !_session.empPrivKey)) {
    throw new Error("business mode の old K1 取得には K2 handle + emp_priv が必要 (= session 状態不正)");
  }
  let encK1;
  try {
    encK1 = await _fetchEncK1V2(_session.signingState, { version: k1Version });
  } catch (e) {
    if (e.code === "version_not_available" || e.code === "deprecated_not_found") {
      const err = new Error(`過去 K1 v${k1Version} は server から削除済です。 admin に「📜 過去 K1 配布」を依頼してください。`);
      err.code = "old_k1_unavailable";
      err.k1Version = k1Version;
      err.original = e;
      throw err;
    }
    throw e;
  }
  // K2 handle + old K1 から old real_MEK を MekKey opaque handle として派生。
  //   bit-equivalence: いずれの経路も K1Key.derive_business_mek_v2(k2Handle, "mek-business-v2")
  //   = HKDF(salt=K1, ikm=K2, info) で同一。
  let oldRealMek;
  if (_session.empPrivHandle) {
    // handle 経路 (= 生 K1 不在): ECIES → K1Key handle → derive_business_mek_v2(k2Handle)。
    const oldK1Handle = await eciesUnwrapToK1Handle(_session.empPrivHandle, encK1);
    try {
      const _info = new TextEncoder().encode("mek-business-v2");
      oldRealMek = oldK1Handle.derive_business_mek_v2(_session.k2Handle, _info);
    } finally {
      if (oldK1Handle && typeof oldK1Handle.free === "function") { try { oldK1Handle.free(); } catch (_) {} }
    }
  } else {
    throw new Error("_getRealMekForVersion: empPrivHandle 必須 (Rust crypto core、 raw empPrivKey 経路廃止)");
  }
  _session._oldRealMekCache.set(k1Version, oldRealMek);
  return oldRealMek;
}

/**
 * Phase 7.3-A.7c: _getRealMekForVersion を CryptoKey 返却に wrap した変種。
 *   records BEK wrap/unwrap は wrapKey/unwrapKey が CryptoKey path で raw 不要に。
 *   current version は _session.mekKey (= 非 extractable) を即 return。
 *   old version は raw を一度 import して cache (= cache も CryptoKey に置き換え)。
 *
 * @param {number|null} k1Version
 * @returns {Promise<CryptoKey>}  mekKey (AES-GCM, 非 extractable)
 */
async function _getMekKeyForVersion(k1Version) {
  if (!_session) throw new Error("locked");
  // Personal mode は session.mekKey があれば使う、 無ければ raw mek を import
  if (currentVaultMode() !== "business") {
    if (_session.mekKey) return _session.mekKey;
    throw new Error("personal session に mekKey (handle) が無い (Rust crypto core 必須)");
  }
  // Business mode
  const curVer = _session.k1Version ?? 1;
  if (k1Version == null || k1Version === curVer) {
    if (_session.mekKey) return _session.mekKey;
    // 異常 fallback (= mekKey が無い session)
    throw new Error("business session に mekKey が無い (= session 状態不正)");
  }
  // 旧 version: 既に CryptoKey cache があればそれを使う
  if (!_session._oldMekKeyCache) _session._oldMekKeyCache = new Map();
  if (_session._oldMekKeyCache.has(k1Version)) return _session._oldMekKeyCache.get(k1Version);
  // 増分1: _getRealMekForVersion は MekKey opaque handle を返す (wrapKey/unwrapKey が duck-type)。
  const oldMek = await _getRealMekForVersion(k1Version);
  if (oldMek && typeof oldMek.aes_gcm_encrypt === "function") {
    _session._oldMekKeyCache.set(k1Version, oldMek);
    return oldMek;
  }
  // raw が来た場合 (= Rust 不在) は不正: old MEK も handle 必須。
  throw new Error("_getMekKeyForVersion: old MEK は MekKey handle 必須 (Rust crypto core)");
}

export async function addRecordUI(input) {
  if (!_session) throw new Error("locked");
  if (!input?.fileBytes || !input?.date || !input?.type) {
    throw new Error("addRecord: fileBytes / date / type required");
  }

  const { fileBytes, mimeType, type, date, amount, currency, counterparty, title, description, tags, filename } = input;
  // Phase 7.0r-8: counterparty OR title のどちらかが必須
  const hasCounterparty = typeof counterparty === "string" && counterparty.trim().length > 0;
  const hasTitle        = typeof title === "string" && title.trim().length > 0;
  if (!hasCounterparty && !hasTitle) {
    throw new Error("addRecord: counterparty or title is required (one of them)");
  }
  // 1) ファイル hash (改ざん検知用)
  const sha256 = new Uint8Array(await crypto.subtle.digest("SHA-256", fileBytes));

  // 2) BEK 生成 + ファイル encrypt
  // 重要: records ファイルには padding を適用しない (vault envelope と異なる)。
  //   - vault envelope は padPlaintext で 80/160/240 KiB バケットに padding するが
  //     records ファイルは生サイズ + AES-GCM tag (16 byte) のみで Arweave に保存。
  //   - base64 encoding は HTTP transport 専用 (server 側で b64uDecode してから
  //     raw bytes を Arweave に書く、cost 計算は raw size baseline)。
  //   → 50 KB の領収書は Arweave 上 50 KB + 16 byte = ~50 KB で課金される。
  // Stage 2c Stage G4 v2 (2026-06-06): Rust handle 経路を優先 (= raw bytes JS 露出ゼロ)。
  //   _session.mekHandle が利用可能 + Personal mode なら Rust path 使用。
  //   業務 mode or rust-crypto 未ロード時は既存 CryptoKey path に fallback。
  let ciphertext, dataIv, wrappedBEK, wrapIv;
  // handle 化: MekKey handle (_session.mekKey、 personal/business 共通) で BekKey 経路に統一。
  const _bekWrapMek = _session.mekKey;
  if (_bekWrapMek && typeof _bekWrapMek.wrap_bek === "function") {
    let bekHandle = null;
    try {
      bekHandle = await generateBekHandleViaRust();
      if (!bekHandle) throw new Error("Rust BekKey.generate() unavailable");
      dataIv = crypto.getRandomValues(new Uint8Array(12));
      ciphertext = await encryptWithBekHandle(bekHandle, dataIv, fileBytes);
      const w = await wrapBekWithMekHandle(_bekWrapMek, bekHandle);
      wrappedBEK = w.wrapped;
      wrapIv = w.iv;
    } finally {
      if (bekHandle && typeof bekHandle.free === "function") {
        try { bekHandle.free(); } catch (_) {}
      }
    }
  } else {
    throw new Error("addRecordUI: Rust crypto core (MekKey/BekKey handle) 必須");
  }

  // 4) Arweave に encrypted file を write (signed fetch + tag)
  const writeRes = await writeRecordFile(ciphertext, _session.signingState);

  // Phase 7.0e refine v9: Turbo 配信が始まる (0-2 分後) までの bridge として
  // ciphertext を localStorage に cache。fetchRecordFileUI が gateway より先にこの
  // cache を見るので、書込み直後でも preview 可能。10 分経過 or gateway 成功時に evict。
  await setRecordFileCache(writeRes.txid, ciphertext).catch(() => {});

  // Phase 7.1-Y: 旧 Phase 7.0e hotfix を削除。record file の txid を
  // _session.latestTxId に書くと、続く saveVault が record file の txid を
  // expectedLatestTxId として送ってしまい、server 側 (account.latestVaultTxId
  // との比較、Phase 7.1-M) で 409 になる。
  // → record file write では session の vault-only latestTxId を変更しない。

  // 5) record メタを構築
  const id = b64uEncode(crypto.getRandomValues(new Uint8Array(16)));
  const record = {
    id,
    type,
    date,                           // ISO 取引年月日
    amount: typeof amount === "number" ? amount : null,
    currency: currency ?? "USD",
    counterparty: counterparty ?? "",
    counterpartyAlias: normalizeCounterparty(counterparty ?? ""),
    title: title ?? "",
    titleAlias: normalizeCounterparty(title ?? ""),
    description: description ?? "",
    tags: Array.isArray(tags) ? tags.slice(0, 32) : [],
    attachments: [{
      txId: writeRes.txid,
      filename: filename ?? null,
      mimeType: mimeType ?? "application/octet-stream",
      size: fileBytes.length,                                 // 平文サイズ (display 用)
      onChainBytes: writeRes.size_bytes ?? ciphertext.length, // Arweave に書かれた byte 数 (cost 計算 baseline)
      // Phase 7.0e refine: server が返す実消費 USD micro (balance から実際に減算された額)。
      // 一覧 card で「この record の消費額」として表示する。一度書いたら不変 (write 時点の price で fix)。
      consumedUsdMicro: writeRes.consumedUsdMicro ?? null,
      referenceUsdMicro: writeRes.referenceUsdMicro ?? null,   // trial 参考額 (請求なし)
      sha256: b64uEncode(sha256),
      encryption: {
        algorithm: "AES-GCM-256",
        wrappedBEK: b64uEncode(wrappedBEK),
        wrapIv: b64uEncode(wrapIv),
        dataIv: b64uEncode(dataIv),
        // Phase 7.2-B v2.4: business mode は K1 version を記録 → rotation 後の transparent fetch 用
        ...(currentVaultMode() === "business" && _session?.k1Version != null ? { k1Version: _session.k1Version } : {}),
      },
    }],
    createdAt: new Date().toISOString(),
    version: 1,
  };

  // 6) vault に追加 (memory のみ、実 saveVault は呼出側が scheduleSave で debounce)
  // Phase 7.0e refine v11: passwords と同じ debounce flow に統一。
  //   旧: ここで await saveVault → 連続 record 追加で vault N 回書込み (cost 高)
  //   新: 呼出側 (app-main.js) が scheduleSave(vault) を呼ぶ → 5 分間に 1 回 batch save
  // 離脱時の安全保証は save-debounce の beforeunload/pagehide/visibilitychange/lock
  // 自動 flush で best-effort 担保。詳細は save-debounce.js のドキュメント参照。
  _session.vault.records.active.push(record);
  _session.vault.recordHistory.push({
    id,
    action: "create",
    at: record.createdAt,
    version: 1,
  });

  // 注意: latestTxId は file txid のまま (vault は未 save)。次回 vault save 後に vault txid に更新される。
  return { record, fileTxId: writeRes.txid, consumedUsdMicro: writeRes.consumedUsdMicro };
}

/**
 * Phase 7.0e: 指定 record の添付ファイルを取得 (Arweave fetch + BEK 復号)。
 * @param {string} recordId
 * @param {number} [attachmentIdx=0]
 * @returns {Promise<{bytes: Uint8Array, mimeType: string}>}
 */
export async function fetchRecordFileUI(recordId, attachmentIdx = 0) {
  if (!_session) throw new Error("locked");
  const records = getCurrentRecords(_session.vault);
  const record = records.find(r => r.id === recordId);
  if (!record) throw new Error(`record not found: ${recordId}`);
  const att = record.attachments?.[attachmentIdx];
  if (!att) throw new Error(`attachment ${attachmentIdx} not found`);

  // Phase 7.0e refine v9: 書込み直後の Turbo 配信前 (0-2 分) は localStorage cache から取得。
  // Vault envelope と同じく、Turbo bundling 完了までの bridge として ciphertext を保持。
  let ciphertext = await getRecordFileCache(att.txId);
  let fromCache = !!ciphertext;
  if (!ciphertext) {
    // 1) Cache miss → gateway fetch (Turbo 配信開始済 = 通常経路)
    ciphertext = await fetchRecordFileBytes(att.txId);
    // gateway 取得成功 → cache はもう不要、evict (localStorage quota 確保)
    deleteRecordFileCache(att.txId).catch(() => {});
  }

  // 2) BEK を MEK で unwrap + 3) BEK で decrypt
  const wrappedBEK = b64uDecode(att.encryption.wrappedBEK);
  const wrapIv = b64uDecode(att.encryption.wrapIv);  // v2.5 hotfix 5: 復元漏れ
  const dataIv = b64uDecode(att.encryption.dataIv);

  let bytes;
  // 2026-11-19: アーカイブした記録 (archivedIn)。 v4 はチャンク鍵で、 v3 は封をしたときの MEK でファイル鍵をほどく。
  if (record.archivedIn) {
    const ref = (_session.vault.records?.chunks ?? []).find((c) => c.id === record.archivedIn);
    if (!ref) throw new Error(`archive not found: ${record.archivedIn}`);
    let bekHandle = null;
    try {
      bekHandle = await unwrapArchivedBek(ref, att, _mekForVersionFn());
      bytes = await decryptWithBekHandle(bekHandle, dataIv, ciphertext);
    } finally {
      if (bekHandle && typeof bekHandle.free === "function") { try { bekHandle.free(); } catch (_) {} }
    }
  } else {
  // Stage 2c Stage G5 (2026-06-06): Rust handle 経路を優先 (= raw bytes JS 露出ゼロ)。
  //   Personal mode + _session.mekHandle 利用可能なら handle path、 業務 mode or
  //   rust-crypto 未ロード時は既存 CryptoKey path に fallback。
  // handle 化: 該当 version の MekKey handle (_getMekKeyForVersion) で BekKey unwrap に統一。
  //   wrap 形式は CryptoKey 経路と同一 (AES-GCM(mek,bek)) のため既存 record とも互換。
  const _bekUnwrapMek = await _getMekKeyForVersion(att.encryption.k1Version);
  if (_bekUnwrapMek && typeof _bekUnwrapMek.unwrap_bek === "function") {
    let bekHandle = null;
    try {
      bekHandle = await unwrapBekWithMekHandle(_bekUnwrapMek, wrappedBEK, wrapIv);
      bytes = await decryptWithBekHandle(bekHandle, dataIv, ciphertext);
    } finally {
      if (bekHandle && typeof bekHandle.free === "function") {
        try { bekHandle.free(); } catch (_) {}
      }
    }
  } else {
    throw new Error("fetchRecordFileUI: Rust crypto core (MekKey/BekKey handle) 必須");
  }
  }

  // 4) 改ざん検知 (sha256 突合)
  const sha256 = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  if (b64uEncode(sha256) !== att.sha256) {
    throw new Error("record file integrity check failed (sha256 mismatch)");
  }

  return { bytes, mimeType: att.mimeType };
}

// ---------------------------------------------------------------------------
// Phase 7.0g: Records 訂正 / 削除 / 履歴 (電子帳簿保存法 真実性確保要件)
// ---------------------------------------------------------------------------
//
// 電子帳簿保存法 (法 4 条 / 規 4 条) は「訂正/削除の事実+内容を確認できること」を
// 要求する。Arpass は append-only schema でこれを満たす:
//   - active[]:      原本 (immutable、最初に書込まれたもの)
//   - corrections[]: 訂正版メタ (id ごとに version を bump、version 最大が現行値)
//   - tombstones[]:  削除済 id list (UI からは非表示、recordHistory に痕跡保持)
//   - recordHistory[]: 全アクションの audit log (create/correct/delete + reason + at)
//
// 物理削除は不可。tombstone を打っても recordHistory + active[] は永久保存される。
// ファイル本体 (Arweave) もそのまま (Arweave は immutable、削除という概念がない)。

/**
 * Phase 7.0g: 既存 record の metadata を訂正。
 * 訂正版を corrections[] に append し、recordHistory に "correct" entry を残す。
 * ファイル本体 (Arweave attachment) は変更しない。再アップロードしたい場合は
 * 削除 + 新規作成が正しい運用。
 *
 * @param {string} recordId
 * @param {Object} updates  訂正したい fields のみ含む partial object
 *   - date?, amount?, currency?, counterparty?, description?, tags?, type?
 * @param {string} reason   訂正理由 (法律上の audit 痕跡として recordHistory に保存)
 * @returns {Promise<{record}>}
 */
export async function correctRecordUI(recordId, updates, reason) {
  if (!_session) throw new Error("locked");
  if (!recordId) throw new Error("correctRecord: recordId required");
  if (!reason || typeof reason !== "string" || reason.trim().length < 1) {
    throw new Error("correctRecord: reason required (electronic bookkeeping law)");
  }

  const vault = _session.vault;
  if (!vault?.records) throw new Error("vault has no records container");

  // 現行 record を取得 (corrections 適用後) — 訂正の baseline は「最新の現行値」
  const current = getCurrentRecords(vault).find(r => r.id === recordId);
  if (!current) throw new Error(`record not found or already deleted: ${recordId}`);

  // 訂正可能な field のみ accept (id / attachments / createdAt は immutable)
  const correctable = ["date", "amount", "currency", "counterparty", "title", "description", "tags", "type"];
  const cleaned = {};
  for (const k of correctable) {
    if (k in (updates ?? {})) cleaned[k] = updates[k];
  }
  if (Object.keys(cleaned).length === 0) {
    throw new Error("correctRecord: no correctable fields in updates");
  }

  // counterparty / title 訂正時は alias も再計算
  if ("counterparty" in cleaned) {
    cleaned.counterpartyAlias = normalizeCounterparty(cleaned.counterparty ?? "");
  }
  if ("title" in cleaned) {
    cleaned.titleAlias = normalizeCounterparty(cleaned.title ?? "");
  }
  // 訂正後も counterparty OR title のどちらかが必須
  const newCp    = ("counterparty" in cleaned) ? cleaned.counterparty : current.counterparty;
  const newTitle = ("title"        in cleaned) ? cleaned.title        : current.title;
  const hasCp    = typeof newCp === "string" && newCp.trim().length > 0;
  const hasTitle = typeof newTitle === "string" && newTitle.trim().length > 0;
  if (!hasCp && !hasTitle) {
    throw new Error("correctRecord: counterparty or title is required (one of them)");
  }

  // version 計算 (現行 + 1)
  const newVersion = (current.version ?? 1) + 1;

  // corrections[] に append (id を保持、active[] の元 record は不変)
  const correction = {
    id: recordId,
    version: newVersion,
    ...cleaned,
    correctedAt: new Date().toISOString(),
  };
  vault.records.corrections.push(correction);
  // 2026-11-19: アーカイブの記録の日付を訂正したら、 その chunk の range を広げる (日付で絞ったときに読むように)。
  //   確定待ちの chunk (記録はまだ active にある) も、 確定すると active から外れるので同じく広げる。
  if ("date" in cleaned) {
    for (const ref of vault.records.chunks ?? []) {
      const holds = ref.id === current.archivedIn || (isPendingChunk(ref) && Array.isArray(ref.itemIds) && ref.itemIds.includes(recordId));
      if (holds) widenChunkRange(ref, cleaned.date);
    }
  }

  // audit log
  vault.recordHistory.push({
    id: recordId,
    action: "correct",
    at: correction.correctedAt,
    version: newVersion,
    fields: Object.keys(cleaned),
    reason: reason.trim().slice(0, 500),
  });

  // 呼出側 (app-main.js) が scheduleSave で debounce save する。
  return { record: { ...current, ...cleaned, version: newVersion } };
}

/**
 * Phase 7.0g: 既存 record を削除 (論理削除)。
 * tombstones[] に id を追加 + recordHistory に "delete" entry。
 * 元の active[] entry とファイル本体 (Arweave) は永久保存される。
 *
 * @param {string} recordId
 * @param {string} reason  削除理由 (法律上の audit 痕跡)
 * @returns {Promise<{recordId}>}
 */
export async function deleteRecordUI(recordId, reason) {
  if (!_session) throw new Error("locked");
  if (!recordId) throw new Error("deleteRecord: recordId required");
  if (!reason || typeof reason !== "string" || reason.trim().length < 1) {
    throw new Error("deleteRecord: reason required (electronic bookkeeping law)");
  }

  const vault = _session.vault;
  if (!vault?.records) throw new Error("vault has no records container");

  // すでに削除済か？
  const tombSet = new Set(vault.records.tombstones.map(t => t.id));
  if (tombSet.has(recordId)) {
    throw new Error(`record already deleted: ${recordId}`);
  }

  // record 存在確認 (corrections 適用後)
  const current = getCurrentRecords(vault).find(r => r.id === recordId);
  if (!current) throw new Error(`record not found: ${recordId}`);

  const at = new Date().toISOString();
  vault.records.tombstones.push({
    id: recordId,
    deletedAt: at,
    reason: reason.trim().slice(0, 500),
  });

  vault.recordHistory.push({
    id: recordId,
    action: "delete",
    at,
    reason: reason.trim().slice(0, 500),
  });

  // 呼出側が scheduleSave で debounce save。
  return { recordId };
}

/**
 * Phase 7.0g: 指定 record の履歴を取得。
 * recordHistory + corrections + tombstones を統合して時系列順に返す。
 *
 * @param {string} recordId
 * @returns {Array<{action, at, version?, fields?, reason?}>}
 */
export function getRecordHistory(recordId) {
  if (!_session) throw new Error("locked");
  const vault = _session.vault;
  if (!vault?.recordHistory) return [];
  const entries = vault.recordHistory
    .filter(h => h.id === recordId)
    .sort((a, b) => (a.at ?? "").localeCompare(b.at ?? ""));
  return entries;
}

/**
 * Phase 7.0g: 削除済 record の一覧を取得 (audit / 復元用、UI には通常非表示)。
 * @returns {Array<{id, deletedAt, reason, originalRecord}>}
 */
export function getDeletedRecords() {
  if (!_session) throw new Error("locked");
  const vault = _session.vault;
  if (!vault?.records) return [];
  const tombs = vault.records.tombstones ?? [];
  const correctionMap = new Map();
  for (const c of (vault.records.corrections ?? [])) {
    const cur = correctionMap.get(c.id);
    if (!cur || (c.version ?? 1) > (cur.version ?? 1)) correctionMap.set(c.id, c);
  }
  return tombs.map(t => {
    const orig = _withArchivedRecords(vault, vault.records.active ?? []).find(r => r.id === t.id);
    const correction = correctionMap.get(t.id);
    return {
      id: t.id,
      deletedAt: t.deletedAt,
      reason: t.reason,
      originalRecord: orig ? (correction ? { ...orig, ...correction } : orig) : null,
    };
  });
}

// ---------------------------------------------------------------------------
// Phase 7.0i: Records chunks overflow (LSM-tree 風 archival)
// ---------------------------------------------------------------------------
//
// 設計意図:
//   active[] が大きくなりすぎると vault envelope size が増え、毎回の
//   saveVault コストが線形に上がる (256KB→256KB×N records)。
//   active[] が threshold を超えたら古い records を chunk に flush し、
//   chunk は別 Arweave file として encrypted upload。vault 本体は chunk
//   reference (txId + range hint + wrapped CEK) のみ保持する。
//
// 検索 (Phase 7.0f filter): 2026-11-19 から、 Records の一覧を開くと要る chunk を loadArchivedRecordsUI で
//   読み込み (日付で絞っているときは range hint が重なるものだけ)、 getCurrentRecords が active と合わせて返す。
//
// セキュリティ (2026-11-19、 v4。 詳しくは records-chunk.js):
//   chunk ごとのチャンク鍵 (MekKey) で中身を暗号化し、 中の各ファイル鍵もチャンク鍵で包み直す。
//   チャンク鍵は MEK で包んで vault.records.chunks[].encryption.wrappedCEK に置く。 Case B / K1 移行は
//   本体の wrappedCEK だけ包み直せばよい (Arweave の上の chunk は書き換えない)。
//   v3 (それまでの形) は中のファイル鍵が封をしたときの MEK のままなので、 鍵を変える前に
//   _prepareArchivesForKeyChange で active に戻す。

const DEFAULT_CHUNK_THRESHOLD = 500;  // active が 500 件超えたら sealing 推奨
const DEFAULT_CHUNK_KEEP      = 100;  // 直近 100 件は active に残す (UI 即応性)

/**
 * Phase 7.0i → 2026-11-19 (v4): active[] が threshold を超えていれば、 古い分を 1 つのアーカイブ (chunk) に封をする。
 *   1) 確定待ちの chunk に入っている記録を除いて、 active を日付の新しい順に並べる
 *   2) 直近 keepRecent 件を残し、 残りを封をする (records-chunk.js の sealChunkV4: チャンク鍵で暗号化し、
 *      中の各ファイル鍵もチャンク鍵で包み直す。 チャンク鍵は今の MEK で包んで wrappedCEK に置く)
 *   3) Arweave に書く (records のファイルと同じ /api/write)
 *   4) chunkRef を vault.records.chunks に足す。 **items は active から外さない** (pending: true)。
 *      bundle が落ちると (functions/api/admin/bundle-dropped.js は返金するだけ) データは戻らないので、
 *      Arweave で確定して読み戻せたら settlePendingChunksUI が active から外す。 一覧は id で重複を除く。
 *   5) recordHistory に "chunk_sealed"
 *
 * @param {Object} [opts]
 * @param {number} [opts.threshold=500]   sealing 開始 threshold
 * @param {number} [opts.keepRecent=100]  active に残す直近件数
 * @returns {Promise<{chunkRef|null, sealed: number}>}
 */
export async function sealOldestChunkUI({ threshold = DEFAULT_CHUNK_THRESHOLD, keepRecent = DEFAULT_CHUNK_KEEP } = {}) {
  if (!_session) throw new Error("locked");
  const vault = _session.vault;
  if (!vault?.records) throw new Error("no records container");
  if (!Array.isArray(vault.records.chunks)) vault.records.chunks = [];

  // 確定待ちの chunk に入っている記録は、 もう一度封をしない (確定するまで active に残しているだけ)
  const pendingIds = _pendingChunkItemIds(vault);
  const active = (vault.records.active ?? []).filter((r) => !pendingIds.has(r.id));
  if (active.length <= threshold) {
    return { chunkRef: null, sealed: 0 };
  }

  // date desc sort (新しい順) — keepRecent 件を残し、残りを sealing 対象に
  const sorted = [...active].sort((a, b) => (b.date ?? "").localeCompare(a.date ?? ""));
  const toSeal = sorted.slice(keepRecent);
  if (toSeal.length === 0) return { chunkRef: null, sealed: 0 };

  const currentMek = _session.mekKey;
  if (!currentMek || typeof currentMek.wrap_mek !== "function") {
    throw new Error("chunk write: Rust crypto core (MekKey handle) 必須");
  }
  const k1Version = (currentVaultMode() === "business" && _session?.k1Version != null) ? _session.k1Version : null;
  const sealed = await sealChunkV4({
    items: toSeal,
    mekForVersion: _mekForVersionFn(),
    currentMek,
    generateKey: generateChunkKeyHandle,
    k1Version,
  });

  // Arweave に書込み (records ファイルと同じ経路)。 書いた直後 (配信前) でも読めるよう、 手元にも置く。
  const writeRes = await writeRecordFile(sealed.ciphertext, _session.signingState);
  await setRecordFileCache(writeRes.txid, sealed.ciphertext).catch(() => {});

  // Phase 7.1-Y: chunk file 書込みでも session の vault-only latestTxId を
  // 変更しない (= record file と同じ理由、Phase 7.1-M 以降は不要)。

  // Range hint (filter で chunk を skip 判定するための meta)。 日付を訂正した記録は、 訂正後の日付も入れる
  //   (封をしたときの元の日付だけだと、 日付で絞ったときにその chunk を読まない)。
  const effDate = new Map(getCurrentRecords(vault).map((r) => [r.id, r.date]));
  const dates = toSeal.flatMap((r) => [r.date, effDate.get(r.id)]).filter(Boolean).sort();
  const chunkRef = {
    id: b64uEncode(crypto.getRandomValues(new Uint8Array(16))),
    txId: writeRes.txid,
    sealedAt: sealed.sealedAt,
    count: toSeal.length,
    range: {
      dateFrom: dates[0] ?? null,
      dateTo:   dates[dates.length - 1] ?? null,
    },
    onChainBytes: writeRes.size_bytes ?? sealed.ciphertext.length,
    consumedUsdMicro: writeRes.consumedUsdMicro ?? null,
    referenceUsdMicro: writeRes.referenceUsdMicro ?? null,   // trial 参考額 (請求なし)
    schemaVersion: CHUNK_SCHEMA_V4,
    pending: true,                                  // Arweave で確定するまで items は active にも残す
    itemIds: toSeal.map((r) => r.id),               // 確定したら active から外す記録 (確定待ちの間は二重に封をしない)
    encryption: sealed.encryption,                  // { algorithm, wrappedCEK (= MEK で包んだチャンク鍵), wrapIv, dataIv, k1Version? }
  };

  // vault state 更新 (memory のみ、saveVault は呼出側 scheduleSave)
  vault.records.chunks.push(chunkRef);
  vault.recordHistory.push({
    id: chunkRef.id,
    action: "chunk_sealed",
    at: chunkRef.sealedAt,
    count: toSeal.length,
    range: chunkRef.range,
  });
  // 封をした中身は手元にあるので、 読み直さずに控える (一覧は active と id で重複を除く)
  _archiveState().items.set(chunkRef.id, _annotateArchived(sealed.items, chunkRef.id));

  return { chunkRef, sealed: toSeal.length };
}

// ---------------------------------------------------------------------------
// 2026-11-19: アーカイブした記録を読む側。 読み込んだ chunk の記録はセッションの中だけに控え
//   (_session.archive)、 vault には入れない (保存されない)。 getCurrentRecords が active と合わせて返す。
// ---------------------------------------------------------------------------
function _archiveState() {
  if (!_session) throw new Error("locked");
  if (!_session.archive) _session.archive = { items: new Map(), errors: new Map(), loading: new Map() };
  return _session.archive;
}
function _annotateArchived(items, chunkId) {
  return (Array.isArray(items) ? items : []).map((it) => ({ ...it, archivedIn: chunkId }));
}
function _pendingChunkItemIds(vault) {
  const ids = new Set();
  for (const c of vault?.records?.chunks ?? []) {
    if (isPendingChunk(c)) for (const id of (Array.isArray(c.itemIds) ? c.itemIds : [])) ids.add(id);
  }
  return ids;
}
// ファイル鍵・チャンク鍵を包んでいる MEK (個人は今の MEK、 業務は記録した K1 版の real_MEK)。 free しない。
function _mekForVersionFn() {
  return (v) => _getMekKeyForVersion(v);
}
async function _fetchChunkCiphertext(chunk, { fresh = false } = {}) {
  if (!fresh) {
    try { const c = await getRecordFileCache(chunk.txId); if (c) return c; } catch (_) { /* fallthrough */ }
  }
  let ct;
  try {
    ct = await fetchRecordFileBytes(chunk.txId);
  } catch (e) {
    if (/not yet available/.test(e?.message || "")) {
      const err = new Error(e.message);
      err.code = "chunk_missing";
      throw err;
    }
    throw e;
  }
  setRecordFileCache(chunk.txId, ct).catch(() => {});   // 取り直したら手元の写しも入れ替える (壊れた写しを残さない)
  return ct;
}
/** active に、 読み込み済みのアーカイブの記録を足す (同じ id は active を使う)。
 *  控えはセッションに結び付け、 渡された vault の chunks の id で引く (chunk の id は 16 バイトの乱数)。
 *  画面の state.vault と session の vault が別のオブジェクトになっていても (保存や最新の取り込みのあと)、
 *  黙って消えないように、 vault のオブジェクトが同じかどうかは見ない。 */
function _withArchivedRecords(vault, active) {
  const st = _session?.archive;
  if (!st || !st.items.size) return active;
  const out = [...active];
  const seen = new Set(active.map((r) => r?.id));
  for (const c of vault.records?.chunks ?? []) {
    const items = st.items.get(c.id);
    if (!items) continue;
    for (const it of items) {
      if (it?.id && !seen.has(it.id)) { seen.add(it.id); out.push(it); }
    }
  }
  return out;
}

/**
 * Phase 7.0i → 2026-11-19: 既存 chunk を Arweave から fetch + decrypt して控える (v3 / v4 とも)。
 * @param {string} chunkId
 * @param {{fresh?: boolean}} [opts]  fresh: 手元の控えを使わずゲートウェイから読む (確定の確かめ)
 * @returns {Promise<{items: Array, sealedAt: string, schemaVersion?: number}>}
 */
export async function loadChunkUI(chunkId, { fresh = false } = {}) {
  if (!_session) throw new Error("locked");
  const vault = _session.vault;
  const chunk = (vault?.records?.chunks ?? []).find(c => c.id === chunkId);
  if (!chunk) throw new Error(`chunk not found: ${chunkId}`);
  // 手元の写しで開けなければネットワークから取り直す (壊れた写しだけで「開けない」としない)
  const json = fresh
    ? await decryptChunk(chunk, await _fetchChunkCiphertext(chunk, { fresh: true }), _mekForVersionFn())
    : await readChunkVerified(chunk, _mekForVersionFn(), (ref, o) => _fetchChunkCiphertext(ref, o));
  _archiveState().items.set(chunk.id, _annotateArchived(json.items, chunk.id));
  return json;
}

/**
 * 2026-11-19: Records の一覧・検索・CSV のために、 要るアーカイブを読み込む。 日付で絞っているときは、
 *   範囲が重なるものだけ (chunkRangeOverlaps)。 確定待ちのもの (items は active にある) と、 前に読めなかった
 *   もの (retry のときを除く) は読まない。
 * @returns {Promise<object>} archivedRecordsStatus と同じ形 + loadedNow
 */
// 日付の絞り込みでどの chunk を読むか。 訂正で日付が変わった記録のうち、 本体にも読み込み済みのアーカイブにも
//   無いもの (どの chunk に入っているか分からない) の新しい日付が範囲に入るなら、 全部の chunk を読む
//   (訂正のときに range を広げているが、 2026-11-19 より前の訂正の保険)。
function _archiveFilterFor(vault, dateFrom, dateTo) {
  const filter = { dateFrom: dateFrom || null, dateTo: dateTo || null };
  if (!filter.dateFrom && !filter.dateTo) return filter;
  const known = new Set((vault?.records?.active ?? []).map((r) => r?.id));
  for (const items of (_session?.archive?.items?.values() ?? [])) for (const it of items) known.add(it?.id);
  const inRange = (d) => typeof d === "string" && (!filter.dateFrom || d >= filter.dateFrom) && (!filter.dateTo || d <= filter.dateTo);
  const orphan = (vault?.records?.corrections ?? []).some((c) => c && "date" in c && !known.has(c.id) && inRange(c.date));
  return orphan ? { dateFrom: null, dateTo: null } : filter;
}

export async function loadArchivedRecordsUI({ dateFrom = "", dateTo = "", retry = false } = {}) {
  if (!_session) throw new Error("locked");
  const st = _archiveState();
  const filter = _archiveFilterFor(_session.vault, dateFrom, dateTo);
  const targets = (_session.vault?.records?.chunks ?? []).filter((c) =>
    !isPendingChunk(c) && !st.items.has(c.id) && chunkRangeOverlaps(c, filter) && (retry || !st.errors.has(c.id)));
  const queue = targets.slice();
  let loadedNow = 0;
  const worker = async () => {
    while (queue.length) {
      const c = queue.shift();
      if (chunkKeyMissing(c)) {   // 以前に「開けない」と分かって鍵を外したもの
        st.errors.set(c.id, { code: "chunk_key_unwrap_failed", kind: "lost" });
        continue;
      }
      let p = st.loading.get(c.id);
      if (!p) { p = loadChunkUI(c.id); st.loading.set(c.id, p); }
      try {
        await p;
        st.errors.delete(c.id);
        loadedNow++;
      } catch (e) {
        st.errors.set(c.id, { code: e?.code || "chunk_load_failed", kind: classifyChunkLoadError(e), message: e?.message || String(e) });
        console.warn("[archive] chunk load failed:", c.id, e?.message || e);
      } finally {
        st.loading.delete(c.id);
      }
    }
  };
  await Promise.all([worker(), worker()]);
  return { ...archivedRecordsStatus({ dateFrom, dateTo }), loadedNow };
}

/**
 * 2026-11-19: アーカイブの読み込みの状況 (日付の絞り込みに重なるものだけ数える。 確定待ちは別に数える)。
 * @returns {{chunks:number, pending:number, loaded:number, failed:number, failedPermanent:number, unloaded:number, loading:number, unloadedCount:number}}
 */
export function archivedRecordsStatus({ dateFrom = "", dateTo = "" } = {}) {
  const out = { chunks: 0, pending: 0, loaded: 0, failed: 0, failedPermanent: 0, unloaded: 0, loading: 0, unloadedCount: 0 };
  if (!_session?.vault?.records) return out;
  const st = _session.archive || { items: new Map(), errors: new Map(), loading: new Map() };
  const filter = _archiveFilterFor(_session.vault, dateFrom, dateTo);
  for (const c of _session.vault.records.chunks ?? []) {
    if (isPendingChunk(c)) { out.pending++; continue; }
    if (!chunkRangeOverlaps(c, filter)) continue;
    out.chunks++;
    if (st.items.has(c.id)) out.loaded++;
    else if (st.errors.has(c.id)) {
      out.failed++;
      if (st.errors.get(c.id)?.kind === "lost") out.failedPermanent++;
    } else {
      out.unloaded++;
      out.unloadedCount += Number(c.count) || 0;
      if (st.loading.has(c.id)) out.loading++;
    }
  }
  return out;
}

/**
 * 2026-11-19: 確定待ちのアーカイブ (pending) を片付ける。
 *   - Arweave で確定 (getTxStatus が "confirmed") していて、 ゲートウェイから読み戻して開け、 封をした記録が
 *     そろっていれば、 その記録を active から外す (pending と itemIds を消し、 confirmedAt を付ける)。
 *   - 封をしてから 14 日たっても確定しなければ、 落ちたものとみなして chunkRef を外す (items は active にある)。
 *   どちらかがあれば changed: true (呼び出し側が保存する)。
 */
// 確定したのに読み戻して開けない (鍵がほどけない・取り直しても復号できない・id が合わない) が、 この回数・この時間
//   続いたら、 その chunkRef を外す (items は active にあるので失わない)。 一時的な失敗 (通信・404) は数えない。
const CHUNK_SETTLE_FAIL_LIMIT = 3;
const CHUNK_SETTLE_FAIL_SPAN_MS = 10 * 60 * 1000;
function _dropPendingChunk(vault, c, now, reason) {
  vault.records.chunks = (vault.records.chunks ?? []).filter((x) => x !== c);
  _session.archive?.items.delete(c.id);
  _session.archive?.settleFails?.delete(c.id);
  vault.recordHistory.push({ id: c.id, action: "chunk_dropped", at: new Date(now).toISOString(), count: c.count ?? null, reason });
}

export async function settlePendingChunksUI({ getStatus = getTxStatus, now = Date.now() } = {}) {
  if (!_session?.vault?.records) return { settled: 0, dropped: 0, changed: false };
  const vault = _session.vault;
  const st = _archiveState();
  if (!st.settleFails) st.settleFails = new Map();   // chunk id → { n, first } (セッションの中だけ)
  let settled = 0, dropped = 0;
  for (const c of [...(vault.records.chunks ?? [])]) {
    if (!isPendingChunk(c)) continue;
    let status = null;
    try { status = await getStatus(c.txId); } catch (_) { status = null; }
    if (status?.state === "confirmed") {
      const noteFail = (why) => {
        const f = st.settleFails.get(c.id) || { n: 0, first: now };
        f.n++;
        st.settleFails.set(c.id, f);
        console.warn("[archive] confirmed chunk is not readable:", c.id, why, f.n);
        if (f.n >= CHUNK_SETTLE_FAIL_LIMIT && now - f.first >= CHUNK_SETTLE_FAIL_SPAN_MS) {
          _dropPendingChunk(vault, c, now, "unreadable");
          dropped++;
        }
      };
      let json;
      try {
        json = await decryptChunk(c, await _fetchChunkCiphertext(c, { fresh: true }), _mekForVersionFn());
      } catch (e) {
        // 鍵がほどけない・取り直しても復号できない → 数える。 通信・404・鍵を取りに行けない → 待つ
        if (classifyChunkLoadError(e) === "lost") noteFail(e?.code);
        else console.warn("[archive] confirmed chunk could not be read back yet:", c.id, e?.message || e);
        continue;
      }
      const ids = new Set(json.items.map((it) => it?.id).filter(Boolean));
      const expected = Array.isArray(c.itemIds) ? c.itemIds : [...ids];
      if (!expected.every((id) => ids.has(id))) {
        noteFail("ids_mismatch");
        continue;
      }
      st.settleFails.delete(c.id);
      vault.records.active = (vault.records.active ?? []).filter((r) => !ids.has(r.id));
      delete c.pending;
      delete c.itemIds;
      c.confirmedAt = new Date(now).toISOString();
      _archiveState().items.set(c.id, _annotateArchived(json.items, c.id));
      vault.recordHistory.push({ id: c.id, action: "chunk_confirmed", at: c.confirmedAt, count: ids.size });
      settled++;
    } else {
      const t = Date.parse(c.sealedAt || "");
      if (Number.isFinite(t) && now - t > CHUNK_PENDING_GIVE_UP_MS) {
        _dropPendingChunk(vault, c, now, "not_confirmed");
        dropped++;
      }
    }
  }
  return { settled, dropped, changed: settled + dropped > 0 };
}

/**
 * 2026-11-19: 鍵を包み直す前 (Recovery の Case B、 業務の K1 移行) のアーカイブの準備。 vault の写しを返す
 *   (元の vault は変えない。 包み直しが途中で止まっても手元は変わらない)。
 *   - どの chunk も、 チャンク鍵 (v3 は CEK) が今の鍵でほどけるかを確かめる。 ほどけないと包み直しの走査が
 *     止まるので、 markLostKeys のときは wrappedCEK を wrappedCEKUnopenable に移す (chunk の参照は残す)。
 *   - v3 の chunk は中身を読み、 今の鍵でファイル鍵が全部ほどける記録だけ active に戻す (ほかの記録と一緒に
 *     包み直される。 Arweave への書き込みはなし)。 全部戻せたら chunk の参照を外す。 ほどけない記録は chunk に残す。
 *   - v4 の chunk は触らない (チャンク鍵を包んだ wrappedCEK だけが、 走査で包み直される)。
 *   - 一時的に読めない (通信・5xx・封をしてまもない 404) v3 の chunk があれば、 何も変えずに止める (code archive_transient)。
 *   - 開けない chunk (鍵がほどけない・復号できない・恒久的に無い) は unreadable に入れて返す (進めても失うものは増えない)。
 * @returns {Promise<{vault: object, moved: number, unreadable: Array, changed: boolean}>}
 */
async function _prepareArchivesForKeyChange(vault, { markLostKeys = false, now = Date.now() } = {}) {
  return prepareArchivesForKeyChange(vault, {
    mekForVersion: _mekForVersionFn(),
    fetchCiphertext: (ref, o) => _fetchChunkCiphertext(ref, o),
    markLostKeys,
    now,
  });
}

/** v3 の chunk で、 まだ鍵の包み直しの前の確かめをしていないものの数 (業務の K1 移行のお知らせに足す)。 */
function _legacyChunksNeedingCheck(vault) {
  return legacyChunksNeedingCheck(vault);
}

/** session の vault を、 同じオブジェクトのまま中身だけ入れ替える (画面側の state.vault が同じものを見ている)。 */
function _replaceSessionVaultContents(next) {
  for (const k of Object.keys(_session.vault)) {
    if (!(k in next)) delete _session.vault[k];
  }
  Object.assign(_session.vault, next);
}

/**
 * Phase 7.0i: chunks の range hint で filter 適用前に skip 判定。
 * date range が overlap しない chunk は load 不要。
 *
 * @param {Object} chunkRef
 * @param {Object} [filter] {dateFrom, dateTo}
 * @returns {boolean} true なら chunk を load する必要あり
 */
export function chunkRangeOverlaps(chunkRef, filter) {
  if (!chunkRef?.range) return true;  // range 不明 → 安全側で load
  const { dateFrom, dateTo } = chunkRef.range;
  if (!filter) return true;
  if (filter.dateFrom && dateTo && dateTo < filter.dateFrom) return false;
  if (filter.dateTo   && dateFrom && dateFrom > filter.dateTo) return false;
  return true;
}

/** Phase 7.0e: counterparty 検索用 normalize (NFKC + ひらがな→カタカナ + 大文字→小文字)。 */
export function normalizeCounterparty(s) {
  if (!s) return "";
  return s.normalize("NFKC")
    .toLowerCase()
    .replace(/[\u3041-\u3096]/g, m => String.fromCharCode(m.charCodeAt(0) + 0x60));
}

// ---------------------------------------------------------------------------
// 内部ヘルパー
// ---------------------------------------------------------------------------

function emptyVault(mode = "personal", companyId = null) {
  // Phase 7.0: vault schema v3 — LSM-style 構造で records を保持。
  // Phase 7.1: mode field 追加 (personal | business | admin) — Business mode の場合は
  //   companyId / employees / policy / additionalAdmins を含む。
  //
  // entries:    パスワードエントリ (既存)
  // credentials: 端末メタデータ
  // records:    LSM-style 構造
  //   active:      直近 records (毎回 main vault に commit される、検索 fast-path)
  //   chunks:      過去の sub-vault refs (immutable、一度書いたら変えない)
  //   corrections: 過去 chunk 内 records への訂正 (id ごとの最新版、append-only)
  //   tombstones:  削除された record の id list (append-only)
  // recordHistory: 訂正/削除の audit log (法律要件: 真実性確保、append-only)
  const v = {
    mode,                                  // "personal" | "business" | "admin"
    entries: [],
    credentials: [],
    records: emptyRecordsContainer(),
    recordHistory: [],
    createdAt: new Date().toISOString(),
    schemaVersion: 3,
  };
  if (mode === "business" || mode === "admin") {
    v.companyId = companyId;
  }
  if (mode === "admin") {
    v.employees = [];                      // [{ userId, displayName, email?, publicKeyHash, encryptedRecovery, addedAt, status, ... }]
    v.policy = {                           // company-wide policy
      requireAttestation: "none",          // "none" | "platform" | "hardware"
      passwordMinLength: 12,
      deviceAddRequiresApproval: true,
      passwordChangeRequiresApproval: true,
      auditLogToArweave: false,
    };
    v.additionalAdmins = [];               // future: [{ userId, displayName, publicKeyHash, addedAt }]
  }
  return v;
}

/** Phase 7.0c: records 容器の空状態を生成。LSM-style {active, chunks, corrections, tombstones}。 */
function emptyRecordsContainer() {
  return {
    active: [],
    chunks: [],
    corrections: [],
    tombstones: [],
  };
}

/**
 * Phase 7.0c: vault の schema を最新 (v3) に on-read migrate。
 * v1 (passwords only) → v2 (records: []) → v3 (records: {active, chunks, ...}) を一括補完。
 * 既存 entries / credentials には無干渉、純粋に missing field 埋めだけ。
 */
export function migrateVaultSchema(vault) {
  if (!vault) return vault;

  // Phase 7.1: mode field 補完 (legacy vault は personal mode 扱い)
  if (typeof vault.mode !== "string") vault.mode = "personal";

  // v1 → v2: records / recordHistory フィールド補完
  if (vault.records === undefined) vault.records = emptyRecordsContainer();
  if (!Array.isArray(vault.recordHistory)) vault.recordHistory = [];

  // v2 (records が plain array) → v3 (LSM-style object) への migrate
  if (Array.isArray(vault.records)) {
    const oldArray = vault.records;
    vault.records = emptyRecordsContainer();
    vault.records.active = oldArray;  // 旧 array は active に流し込む
  }

  // v3 安全弁: 各 sub-array が欠落していれば補完
  const r = vault.records;
  if (!Array.isArray(r.active))      r.active = [];
  if (!Array.isArray(r.chunks))      r.chunks = [];
  if (!Array.isArray(r.corrections)) r.corrections = [];
  if (!Array.isArray(r.tombstones))  r.tombstones = [];

  vault.schemaVersion = 3;
  return vault;
}

/** Phase 7.0c: 現在 active な records を取得 (corrections + tombstones 適用後)。
 *  2026-11-19: 読み込み済みのアーカイブ (loadArchivedRecordsUI) の記録も含める (archivedIn: chunk id 付き)。
 *  訂正・削除は id で当たる。 同じ id が active にあれば active を使う (確定待ちの間など)。 */
export function getCurrentRecords(vault) {
  if (!vault?.records) return [];
  const { active, corrections, tombstones } = vault.records;
  // 削除済 id set
  const tombSet = new Set((tombstones ?? []).map(t => t.id));
  // 訂正 map (id ごとの最新 version)
  const correctionMap = new Map();
  for (const c of (corrections ?? [])) {
    const cur = correctionMap.get(c.id);
    if (!cur || (c.version ?? 1) > (cur.version ?? 1)) correctionMap.set(c.id, c);
  }
  // active (+ 読み込み済みのアーカイブの記録、 2026-11-19) に対して corrections を override + tombstones で除外
  return _withArchivedRecords(vault, active ?? [])
    .filter(r => !tombSet.has(r.id))
    .map(r => {
      const correction = correctionMap.get(r.id);
      return correction ? { ...r, ...correction } : r;
    });
}

// 残高取得 (UI から「+ クレジット購入」判定等に使う)
// /api/balance の合流キャッシュ。 残高 polling・refreshHeader・fetchVaultStatus が
//   近接して getBalanceUI を呼んでも、 TTL の間は 1 本の fetch に束ねる。 これで
//   Cloudflare のレート制限 (429 → 数分ブロック) に当たりにくくする。
let _balanceCache = null;  // { ts, promise }
const _BALANCE_CACHE_MS = 3000;

/**
 * _balanceCache を強制無効化。 Stripe 購入 polling 開始時等、 server 側で
 * credit が増えるイベントを待つ瞬間に呼ぶと、 直後の getBalanceUI が必ず
 * fresh fetch を行う。 これを呼ばないと過去 3 秒以内の stale promise を
 * 掴んで webhook 着信を見逃すことがある。
 */
export function invalidateBalanceCache() {
  _balanceCache = null;
}

export async function getBalanceUI(opts = {}) {
  if (!_session) throw new Error("locked");
  const now = Date.now();
  // opts.force=true で cache を無視 (= write 直後の refreshHeader 等)
  if (!opts.force && _balanceCache && now - _balanceCache.ts < _BALANCE_CACHE_MS) {
    return _balanceCache.promise;
  }
  const p = _getBalanceSettlingVoucher();   // 2026-11-20: 口座が見つからず許可証があれば、 移し替えを済ませてから
  _balanceCache = { ts: now, promise: p };
  return p;
}

// ---------------------------------------------------------------------------
// refreshFromServerLatest (Phase 5.3-D)
// ---------------------------------------------------------------------------

/**
 * unlock 直後に呼ばれる想定。サーバ側 KV の最新 latestTxId を取得し、
 * 我々が今 session に持っている vault と差があるか確認する。
 *
 * - server.latestTxId === session.latestTxId → 何もしない (cache は最新)
 * - server.latestTxId !== session.latestTxId → 別端末で更新あり
 *     1. fetchEnvelope(server.latestTxId, outerKeyBytes) で新 envelope を取得
 *        (cache に hit すれば即時、なければ network。Phase 5.3 cache-first 経路)
 *     2. session に保存済の MEK で本体 c を復号 → 新 vault JSON
 *     3. session を更新 (vault / lastEnvelope / latestTxId)
 *     4. localStorage の meta.latestTxId も更新
 *
 * 楽観ロック (saveVault が送る expectedLatestTxId) は session.latestTxId を
 * 参照するため、refresh 後は最新の txid に更新されている → 上書きが可能になる。
 *
 * @returns {Promise<{
 *   refreshed: boolean,
 *   latestTxId: string | null,
 *   oldTxId?: string,
 *   vault?: object,
 *   entriesBefore?: number,
 *   entriesAfter?: number,
 * }>}
 */
export async function refreshFromServerLatest() {
  if (!_session) throw new Error("locked");
  // history フォールバックで開いた session は、 サーバ最新(= 手元の Passkey/Master では
  //   開けない別系列の版)を採用してはいけない。 採用すると body は同 MEK で復号できてしまう
  //   ため lastEnvelope が別系列の wrap に差し替わり、 次の save がその wrap を流用して
  //   永久に開けない版を書き続ける。 復旧 session は据え置き、 save (forceOverwrite) が
  //   pk-slot を奪取して canonical 化する。
  if (_session.restoredFromHistory) {
    console.warn("[refresh] restoredFromHistory session — サーバ最新は手元 factor で開けないので採用しない (save が奪取する)");
    return { refreshed: false, latestTxId: _session.latestTxId, skippedForRestored: true };
  }
  const serverInfo = await getBalance(_session.signingState);
  // Phase 7.1-M: server の vault 専用 latest のみを使用 (account.latestTxId は record file
  // chunk write も含む umbrella なので、vault envelope decrypt には使えない)。
  // ★ latestTxId への fallback は廃止 — record tx を vault と誤認して decrypt 失敗する
  //   バグの原因になっていた (Yamaki さんの実機で確認、2026-05-13)。
  // latestVaultTxId が null なら「サーバに vault write 履歴なし」= 何もせず return。
  const serverTxId = serverInfo?.latestVaultTxId ?? null;
  const oldTxId = _session.latestTxId;

  if (!serverTxId) return { refreshed: false, latestTxId: oldTxId };
  if (serverTxId === oldTxId) return { refreshed: false, latestTxId: oldTxId };

  // Phase 7.1-AI: server が「自分が以前書いた古い TX」を返してきた場合は
  //   KV eventual consistency の遅延キャッシュ。 session を巻き戻さない。
  if (_session.recentlyWrittenTxIds?.has(serverTxId)) {
    console.warn(`[refresh] stale server cache detected — server returned ${serverTxId} but session is at ${oldTxId} (recently written). Skipping rewind.`);
    return { refreshed: false, latestTxId: oldTxId, staleCacheDetected: true };
  }

  // 別端末更新を検知 → 最新 envelope を取得して再復号
  //   Phase 7.2-B (α): bundler propagation を retry/wait で待つ (= 直近 write が
  //   まだ Turbo / Arweave 上に乗っていないケース対策、 conflict reload button から呼ばれる
  //   経路で特に重要)。
  //   v2.6 hotfix: outer decrypt 失敗は伝播ではなく cross-talk (= server pointer が
  //   別 outerKey の tx を指す)。 retry しても永久に失敗するので即座に return。
  let envelope = null;
  let lastErr = null;
  const delays = [0, 500, 1500, 3000, 6000, 10000];
  for (let i = 0; i < delays.length; i++) {
    if (delays[i] > 0) {
      console.log(`[refresh] Arweave 伝播待ち... (${i+1}/${delays.length})`);
      await new Promise(res => setTimeout(res, delays[i]));
    }
    try {
      // Stage 2c Stage D2: outerKeyHandle (= Rust OuterKey handle) があれば優先使用、 fallback で既存 path
      const r = await fetchEnvelope(serverTxId, (_session.outerKeyHandle ?? _session.outerKey ?? _session.outerKeyBytes));
      if (r?.envelope) { envelope = r.envelope; break; }
    } catch (e) {
      lastErr = e;
      // outer decrypt 失敗は retry 不能 (= server pointer が cross-talk で別 outerKey の tx)
      const msg = String(e?.message ?? "");
      if (msg.includes("Outer envelope decryption failed")) {
        console.warn(`[refresh] cross-talk detected (server pointer points to envelope with different outerKey, txid=${serverTxId}) — adopting serverTxId for next save (will overwrite cross-talk pointer)`);
        // v2.6 hotfix: cross-talk pointer を承認 → 次の saveVault が expectedLatestTxId match
        //   になり、 自分の envelope で server pointer を自然に上書きする (= self-heal)。
        //   _session.latestTxId を server の値に同期しないと、 次の save が 409 conflict で
        //   永久に失敗する (「他で書込み」 modal が誰も触ってないのに出る原因)。
        _session.latestTxId = serverTxId;
        patchMeta({ latestTxId: serverTxId });
        return { refreshed: false, latestTxId: serverTxId, crossTalkDetected: true };
      }
      console.warn(`[refresh] fetch attempt ${i+1} failed:`, e?.message);
    }
  }
  if (!envelope) {
    throw new Error("Server は " + serverTxId + " を最新としていますが、 Arweave/Turbo から取得できません (= bundling 中、 数分後に再試行してください): " + (lastErr?.message || "unknown"));
  }
  const newVault = await _decryptBodyWithSessionMek(envelope);

  const entriesBefore = _session.vault?.entries?.length ?? 0;
  const entriesAfter  = newVault?.entries?.length ?? 0;

  _session.vault = newVault;
  _session.lastEnvelope = envelope;
  _session.latestTxId = serverTxId;
  // 2026-11-15: 別の端末の書き込みに合わせた。 そちらでマスターが変わったかもしれないので、 用意していた写しは捨てる
  _session.masterCopyPending = null;
  patchMeta({ latestTxId: serverTxId });

  return {
    refreshed: true,
    latestTxId: serverTxId,
    oldTxId,
    vault: newVault,
    entriesBefore,
    entriesAfter,
  };
}

/**
 * 既に MEK は session にあるので、envelope の本体 c を直接 AES-GCM 復号する。
 * decryptVault を経由しないのは、unlock 時の factors (password / prfOutput /
 * recoveryMaterial) を session に保持していないため。MEK ベース直接復号は
 * 暗号学的に同等。
 */
async function _decryptBodyWithSessionMek(envelope) {
  // Phase 7.3-A.7b: 本体復号は _session.mekKey (MekKey handle) のみで行う。
  if (!_session?.mekKey) throw new Error("locked");

  // Phase 7.2-B v2: Business mode は K1 rotation 検知時に server から新 K1 を取り直す。
  //   v2 では envelope.w_emp から emp_priv を復号 → /api/corp/fetch-enc-k1 で新 enc_K1 取得 →
  //   eciesUnwrapForRecipient で K1 → HKDF(K1, K2) で新 real_MEK を計算する。
  //   k1Version が session のものと異なる場合 (= 別端末で rotation 発生時) も同じ flow で更新。
  // Phase 7.3-A.9 part 4: V1/V2 両対応。 k2HkdfKey があれば V2 path、 無ければ V1 raw K2。
  // incr3: handle session 対応 — k2Handle のみ保有する session でも K1 rotation 検知を有効化。
  // handle 一本化: k2Handle + empPrivHandle 必須 (CryptoKey/raw 経路は廃止)。
  if (envelope?.m === "business" && envelope?.w_emp && _session.k2Handle && _session.empPrivHandle) {
    const cid = envelope.cid || _session.vault?.companyId;
    if (cid) {
      try {
        // handle 一本化: empPrivHandle で ECIES → K1Key handle、 mek は WASM 内派生 (生 K1/K2 不在、 fallback 無し)。
        const encK1 = await _fetchEncK1V2(_session.signingState);
        const _newK1Handle = await eciesUnwrapToK1Handle(_session.empPrivHandle, encK1);
        if (_session.k1Handle && typeof _session.k1Handle.free === "function") {
          try { _session.k1Handle.free(); } catch (_) {}
        }
        _session.k1Handle = _newK1Handle;
        const _enc = new TextEncoder();
        const _info = _enc.encode("mek-business-v2");
        const newMekKey = _session.k1Handle.derive_business_mek_v2(_session.k2Handle, _info);
        const newMekHkdfKey = _session.k1Handle.derive_business_mek_v2(_session.k2Handle, _info);
        _session.mekKey = newMekKey;
        _session.mekHkdfKey = newMekHkdfKey;
        _session.k1Version = encK1.k1Version ?? _session.k1Version ?? null;
      } catch (e) {
        console.warn("[refresh-decrypt] v2 K1 refetch failed, falling back to session.mek:", e?.message);
      }
    }
  }

  // Phase 7.3-A.3: session.mekKey があれば直接使う (= importKey 不要)
  // Phase 2-H2: aesGcmDecryptRaw 経由で handle/CryptoKey 自動 dispatch
  if (!_session.mekKey) throw new Error("decrypt body: _session.mekKey (handle) 必須 (Rust crypto core)");
  const mekKey = _session.mekKey;
  const paddedBuf = await aesGcmDecryptRaw(mekKey, b64uDecode(envelope.i), b64uDecode(envelope.c));
  const real = unpadPlaintext(new Uint8Array(paddedBuf));
  return JSON.parse(new TextDecoder().decode(real));
}

// ---------------------------------------------------------------------------
// Stripe Checkout — 認証付きで /api/checkout を呼んで Stripe URL を取得する。
// ---------------------------------------------------------------------------


/**
 * /api/checkout に signed POST して Stripe Checkout Session URL を返す。
 * 呼び出し側 (app.html) が unlock 済みの session を持っている前提。
 *
 * @param {string} packKey   "starter-100" / "standard-500" / etc.
 * @param {Object} [opts]
 * @param {string} [opts.locale]    Stripe Checkout の locale (例: "en", "ja", "zh")
 *                                  未指定時はサーバ側で "auto"
 * @param {string} [opts.currency]  決済通貨 ("jpy" / "usd")。
 *                                  未指定時はサーバ側で "jpy" (= ja デフォルト)。
 * @returns {Promise<{ url: string, sessionId: string, currency, unitAmount, ... }>}
 */
// IAP(アプリ内課金) 検証: 解錠後の署名リクエストで native ストアのレシートを
//   サーバへ送り、検証＋クレジット付与してもらう。Stripe の checkoutSessionUI と同じ
//   signedFetch(_session.signingState) 認証を使う。
export async function iapVerifyApple(signedTransaction) {
  const r = await signedFetch("/api/iap/apple", "POST", { signedTransaction }, _session.signingState);
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.ok) throw new Error(j.error || `iap/apple ${r.status}`);
  return j;
}
export async function iapVerifyGoogle(productId, purchaseToken) {
  const r = await signedFetch("/api/iap/google", "POST", { productId, purchaseToken }, _session.signingState);
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.ok) throw new Error(j.error || `iap/google ${r.status}`);
  return j;
}

/**
 * Postpaid (docs/postpaid-billing-design.md): Stripe Checkout セッション作成。
 * kind: "registration" (登録料 ¥300) | "settlement" (未払額の精算 — 金額はサーバ計算)
 * 旧 pack 指定は廃止 (サーバが 410 pack_discontinued を返す)。
 */
export async function checkoutSessionUI(kind, opts = {}) {
  if (!_session) throw new Error("locked — unlock first");
  const body = { kind };
  if (opts.locale) body.locale = opts.locale;
  if (opts.currency) body.currency = opts.currency;   // ja=jpy / 他=usd (表示と請求通貨を一致させる)
  const r = await signedFetch("/api/checkout", "POST", body, _session.signingState);
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.ok) {
    const err = new Error(`checkout failed: ${j.error || r.status}`);
    err.code = j.code || null;
    err.status = r.status;
    throw err;
  }
  return j;  // { ok: true, url, sessionId, kind, chargeJpy, settleUsdMicro, publicKeyHash }
}

// ---------------------------------------------------------------------------
// Phase 6.3: Corporate Wallet Sharing — UI helpers
// ---------------------------------------------------------------------------

/** GET /api/corp/info — 自分の所属情報 (member/admin/none) を取得 */
/**
 * Phase 7.2-B v2: 廃止された v1 helper の互換 stub。
 *
 * v1 では admin が会社 server keypair を生成し vault.serverPrivateKeys に escrow して
 * いたが、 v2 で server keypair / company privkey の永続保管は完全撤廃された。
 * 既存 caller が壊れないよう no-op を返すだけ。
 *
 * @returns {Promise<{ ok: boolean, deprecated: boolean }>}
 */
export async function ensureAdminCorpKeypair() {
  // Phase 7.2-B v2: admin server-keypair 管理は v1 specific。 v2 では admin は自分用の
  //   K1 を生成 + 各社員に per-employee ECIES wrap で配布する設計のため、 server-side
  //   keypair は保管しない。 このヘルパーは no-op で残す (= 既存 caller が壊れないように)。
  return { ok: true, deprecated: true, message: "v2 ではこの操作は不要" };
}

export async function corpInfoUI() {
  if (!_session) throw new Error("locked");
  const r = await signedFetch("/api/corp/info", "GET", null, _session.signingState);
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(`corp info failed: ${j.error || r.status}`);
  return j;  // { ok: true, member: {...}|null, admin?: {...} }
}

/** POST /api/corp/join — invite code で会社に参加 */
export async function corpJoinUI(code) {
  if (!_session) throw new Error("locked");
  const r = await signedFetch("/api/corp/join", "POST", { code }, _session.signingState);
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.ok) throw new Error(j.error || `join failed (${r.status})`);
  return j;
}

/** POST /api/corp/leave — 会社から離脱 */
export async function corpLeaveUI() {
  if (!_session) throw new Error("locked");
  const r = await signedFetch("/api/corp/leave", "POST", {}, _session.signingState);
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.ok) throw new Error(j.error || `leave failed (${r.status})`);
  return j;
}

/** POST /api/corp/admin/slot-create — Admin が新規 slot 発行 → invite code を返す */
export async function corpSlotCreateUI() {
  if (!_session) throw new Error("locked");
  const r = await signedFetch("/api/corp/admin/slot-create", "POST", {}, _session.signingState);
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.ok) throw new Error(j.error || `slot-create failed (${r.status})`);
  return j;  // { ok: true, slotId, code, codeExpiry }
}

/** POST /api/corp/admin/slot-revoke — Admin が slot を切る (member binding 削除、code 再発行) */
export async function corpSlotRevokeUI(slotId) {
  if (!_session) throw new Error("locked");
  const r = await signedFetch("/api/corp/admin/slot-revoke", "POST", { slotId }, _session.signingState);
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.ok) throw new Error(j.error || `slot-revoke failed (${r.status})`);
  return j;
}

/** POST /api/corp/admin/slot-regenerate — Admin が pending slot の code を再生成 */
export async function corpSlotRegenerateUI(slotId) {
  if (!_session) throw new Error("locked");
  const r = await signedFetch("/api/corp/admin/slot-regenerate", "POST", { slotId }, _session.signingState);
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.ok) throw new Error(j.error || `slot-regenerate failed (${r.status})`);
  return j;
}


// ---------------------------------------------------------------------------
// Phase 7.1: Business mode UI helpers (relay + device-request + admin)
// ---------------------------------------------------------------------------

/** POST /api/corp/relay/send — ECIES 暗号化済 payload を recipient に push */
export async function corpRelaySendUI({ to, kind, payload }) {
  if (!_session) throw new Error("locked");
  const r = await signedFetch("/api/corp/relay/send", "POST", { to, kind, payload }, _session.signingState);
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.ok) throw new Error(j.error || `relay-send failed (${r.status})`);
  return j;
}

/** GET /api/corp/relay/inbox — 自分宛 relay 一覧取得 */
export async function corpRelayInboxUI() {
  if (!_session) throw new Error("locked");
  const r = await signedFetch("/api/corp/relay/inbox", "GET", null, _session.signingState);
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.ok) throw new Error(j.error || `relay-inbox failed (${r.status})`);
  return j;  // { ok, items: [...] }
}

/** POST /api/corp/relay/ack — 受信完了 ack → server から削除 */
export async function corpRelayAckUI(id) {
  if (!_session) throw new Error("locked");
  const r = await signedFetch("/api/corp/relay/ack", "POST", { id }, _session.signingState);
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.ok) throw new Error(j.error || `relay-ack failed (${r.status})`);
  return j;
}

// Phase 7.1-AC: ephemeral signing state を渡せる variant (= 新端末で _session が無い時に使う)
export async function corpRelayInboxWithStateUI(signingState) {
  const r = await signedFetch("/api/corp/relay/inbox", "GET", null, signingState);
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.ok) throw new Error(j.error || `relay-inbox failed (${r.status})`);
  return j;
}
export async function corpRelayAckWithStateUI(signingState, id) {
  const r = await signedFetch("/api/corp/relay/ack", "POST", { id }, signingState);
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.ok) throw new Error(j.error || `relay-ack failed (${r.status})`);
  return j;
}

/** POST /api/corp/device-request/create — 社員が機種追加/Pwd 変更/Deep Recovery を request */
export async function corpDeviceRequestCreateUI({ kind, newDevicePubKey, displayName }) {
  if (!_session) throw new Error("locked");
  const r = await signedFetch("/api/corp/device-request/create", "POST",
    { kind, newDevicePubKey, displayName }, _session.signingState);
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.ok) throw new Error(j.error || `device-request-create failed (${r.status})`);
  return j;  // { ok, reqId }
}

/** GET /api/corp/device-request/poll — 自分の request の status 確認 */
export async function corpDeviceRequestPollUI(reqId) {
  if (!_session) throw new Error("locked");
  const r = await signedFetch(`/api/corp/device-request/poll?reqId=${encodeURIComponent(reqId)}`, "GET", null, _session.signingState);
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.ok) throw new Error(j.error || `device-request-poll failed (${r.status})`);
  return j;  // { ok, status: "pending"|"approved"|"denied"|"expired", ... }
}

/** GET /api/corp/admin/inbox — Admin が pending request 一覧取得 */
export async function corpAdminInboxUI() {
  if (!_session) throw new Error("locked");
  const r = await signedFetch("/api/corp/admin/inbox", "GET", null, _session.signingState);
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.ok) throw new Error(j.error || `admin-inbox failed (${r.status})`);
  return j;  // { ok, items: [...] }
}

/** POST /api/corp/admin/approve — Admin が request を承認 + payload push */
export async function corpAdminApproveUI({ reqId, payload }) {
  if (!_session) throw new Error("locked");
  const r = await signedFetch("/api/corp/admin/approve", "POST", { reqId, payload }, _session.signingState);
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.ok) throw new Error(j.error || `admin-approve failed (${r.status})`);
  return j;  // { ok, relayId }
}

/** POST /api/corp/admin/deny — Admin が request を拒否 */
export async function corpAdminDenyUI({ reqId, reason }) {
  if (!_session) throw new Error("locked");
  const r = await signedFetch("/api/corp/admin/deny", "POST", { reqId, reason }, _session.signingState);
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.ok) throw new Error(j.error || `admin-deny failed (${r.status})`);
  return j;
}

// Phase 7.1-AC: Admin が「機種追加コード」を発行する
/** POST /api/corp/admin/device-add-code/create — admin が特定社員の機種追加コード発行 */
export async function corpAdminDeviceAddCodeCreateUI({ empPkHash, autoApprove }) {
  if (!_session) throw new Error("locked");
  if (!isAdminMode()) throw new Error("not admin mode");
  const r = await signedFetch("/api/corp/admin/device-add-code/create", "POST",
    { empPkHash, autoApprove: !!autoApprove }, _session.signingState);
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.ok) throw new Error(j.error || `device-add-code-create failed (${r.status})`);
  return j;  // { ok, code, expiresInSeconds, autoApprove }
}

// Phase 7.2-E: ZK audit log — push / pull / ack helpers
/** POST /api/corp/audit/push — corp member auth, ECIES blob 受付 */
export async function corpAuditPushUI(encryptedB64u) {
  if (!_session) throw new Error("locked");
  const r = await signedFetch("/api/corp/audit/push", "POST", { encrypted: encryptedB64u }, _session.signingState);
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.ok) throw new Error(j.error || `audit/push failed (${r.status})`);
  return j;
}
/** GET /api/corp/audit/pull — admin only */
export async function corpAuditPullUI() {
  if (!_session) throw new Error("locked");
  if (!isAdminMode()) throw new Error("not admin mode");
  const r = await signedFetch("/api/corp/audit/pull", "GET", null, _session.signingState);
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.ok) throw new Error(j.error || `audit/pull failed (${r.status})`);
  return j;
}
/** POST /api/corp/audit/ack — admin only */
export async function corpAuditAckUI(ids) {
  if (!_session) throw new Error("locked");
  if (!isAdminMode()) throw new Error("not admin mode");
  const r = await signedFetch("/api/corp/audit/ack", "POST", { ids }, _session.signingState);
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.ok) throw new Error(j.error || `audit/ack failed (${r.status})`);
  return j;
}

// Phase 7.2-A: admin が会社の IP allowlist + ネットワーク policy を更新
/** POST /api/corp/admin/set-ip-policy — admin auth */
/** 素早い解錠 (設計書 §7): 会社の社員がマスターなしで開けるか (管理者だけ)。 */
export async function corpAdminSetQuickUnlockUI(allowed) {
  if (!_session) throw new Error("locked");
  if (!isAdminMode()) throw new Error("not admin mode");
  const r = await signedFetch("/api/corp/admin/set-quick-unlock", "POST", { allowed: allowed === true }, _session.signingState);
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.ok) {
    const err = new Error(j.error || `set-quick-unlock failed (${r.status})`);
    err.code = j.code;
    throw err;
  }
  return j;  // { ok, quickUnlockAllowed }
}

export async function corpAdminSetIpPolicyUI({ ipAllowlist, blockPersonalFromOurNetwork, autoRotateOnOffboard, restrictReadToAllowlist }) {
  if (!_session) throw new Error("locked");
  if (!isAdminMode()) throw new Error("not admin mode");
  const body = {};
  if (Array.isArray(ipAllowlist)) body.ipAllowlist = ipAllowlist;
  if (typeof blockPersonalFromOurNetwork === "boolean") body.blockPersonalFromOurNetwork = blockPersonalFromOurNetwork;
  if (typeof autoRotateOnOffboard === "boolean") body.autoRotateOnOffboard = autoRotateOnOffboard;
  if (typeof restrictReadToAllowlist === "boolean") body.restrictReadToAllowlist = restrictReadToAllowlist;
  const r = await signedFetch("/api/corp/admin/set-ip-policy", "POST", body, _session.signingState);
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.ok) {
    const err = new Error(j.error || `set-ip-policy failed (${r.status})`);
    err.code = j.code;
    err.offender = j.offender;
    throw err;
  }
  return j;  // { ok, company: { ipAllowlist, blockPersonalFromOurNetwork, autoRotateOnOffboard } }
}

// Phase 7.1-AC: 完全 lockout した社員の新端末が code を引き換える (unauth path)
/** POST /api/corp/device-add/redeem — UNAUTHENTICATED, code is the auth */
export async function corpDeviceAddRedeemUI({ code, newDevicePubKey, displayName }) {
  const r = await fetch("/api/corp/device-add/redeem", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ code, newDevicePubKey, displayName }),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || !j.ok) {
    const err = new Error(j.error || `redeem failed (${r.status})`);
    err.code = j.code;
    throw err;
  }
  return j;  // { ok, reqId, autoApprove, expiresInSeconds }
}

/**
 * Admin が自分の public key (= 社員の Recovery を ECIES で暗号化する宛先) を取得する用。
 * vault-client の signingState から publicKeyRaw を露出する小さな getter。
 */
export function adminPublicKeyRaw() {
  return _session?.signingState?.publicKeyRaw ?? null;
}

/**
 * Phase 7.1-F: Admin が employees[] にある社員の encryptedRecovery を MEK で decrypt して
 * Recovery 文字列を取得する。
 *
 * @param {string} employeePkHash  対象社員の publicKeyHash
 * @returns {Promise<string|null>} Recovery 文字列 "RS1-..."、見つからない場合は null
 */
export async function decryptEmployeeRecoveryUI(employeePkHash) {
  if (!_session) throw new Error("locked");
  const employees = _session.vault?.employees || [];
  const emp = employees.find(e => e.publicKeyHash === employeePkHash);
  if (!emp || !emp.encryptedRecovery) return null;
  // Stage 2 A-3: admin vault (= personal envelope) の MEK handle。 旧実装の _session.mek は handle 化後 null。
  const base = _recoveryKeyBase();
  if (!base) throw new Error("session に MEK handle が無い");
  return await decryptRecoveryWithMek(emp.encryptedRecovery, base);
}

/**
 * Phase 7.1: Admin が employees[] に新規社員を追加する (= recovery-deposit を受け取った直後)。
 * vault.employees.push() してから saveVault が必要。
 *
 * @param {object} emp { userId, displayName, email?, publicKeyHash, recovery (plaintext) }
 */
export async function addEmployeeUI({ userId, displayName, email, publicKeyHash, recovery, createdAtArweave }) {
  if (!_session) throw new Error("locked");
  if (!isAdminMode()) throw new Error("not admin mode");
  if (!recovery) throw new Error("recovery required");
  // Stage 2 A-3: admin の MEK handle で保護 (旧実装の _session.mek は handle 化後 null で throw していた)。
  const base = _recoveryKeyBase();
  if (!base) throw new Error("session に MEK handle が無い");
  const encryptedRecovery = await encryptRecoveryWithMek(recovery, base);
  const employees = _session.vault.employees || (_session.vault.employees = []);
  // 既存に同じ publicKeyHash があれば更新 (= 機種追加後の re-deposit 等)
  const existingIdx = employees.findIndex(e => e.publicKeyHash === publicKeyHash);
  const record = {
    userId,
    displayName: displayName || userId,
    email: email || undefined,
    publicKeyHash,
    encryptedRecovery,
    addedAt: new Date().toISOString(),
    status: "active",
    createdAtArweave: createdAtArweave || undefined,
  };
  if (existingIdx >= 0) employees[existingIdx] = { ...employees[existingIdx], ...record };
  else employees.push(record);
  return record;
}

/**
 * Phase 7.1-S: admin の vault.employees[] から該当 publicKeyHash の社員を削除。
 * 退社処理フローから呼ばれる。スケジュール save は呼出側 (app-main.js) が
 * scheduleSave(currentVault()) で行う。
 *
 * @param {string} publicKeyHash 削除対象社員の publicKeyHash
 * @returns {boolean} true: 削除した、false: 該当無し
 */
export function removeEmployeeUI(publicKeyHash) {
  if (!_session) throw new Error("locked");
  if (!isAdminMode()) throw new Error("not admin mode");
  if (!Array.isArray(_session.vault.employees)) return false;
  const before = _session.vault.employees.length;
  _session.vault.employees = _session.vault.employees.filter(e => e.publicKeyHash !== publicKeyHash);
  return _session.vault.employees.length < before;
}

/**
 * 自分の signing private key を返す (= ECIES 復号で使う)。
 * signingPrivateKey は CryptoKey なので、ECDH 用の raw scalar は別途 derive 必要
 * — 既存の deriveSigningKey が privateKeyJwk.d を持っているのでそこから取り出す。
 */
export async function currentSigningPrivateKeyRaw() {
  if (!_session) return null;
  // Phase 2-H1: Rust SigningKey opaque handle path — handle が session に居れば直接取り出し
  //   (= handle 内部 raw bytes を 32-byte big-endian で返す。 ECIES 復号 caller のみが使う)。
  //   修正: 署名鍵は _session.signingState.signingPrivateKey 配下にある (トップレベルではない)。
  //   旧コードは _session.signingPrivateKey (= 常に undefined) を読んでおり、 admin の handle
  //   経路 (mekHkdfKey=null) で監査ログ復号が常に失敗していた。
  const sp = _session.signingState?.signingPrivateKey ?? _session.signingPrivateKey;
  if (sp && typeof sp.private_key_raw === "function") {
    try {
      const raw = sp.private_key_raw();
      if (raw && raw.length === 32) return new Uint8Array(raw);
    } catch (e) {
      console.warn("[currentSigningPrivateKeyRaw] handle.private_key_raw failed:", e?.message || e);
    }
  }
  // Legacy path: signingPrivateKey が CryptoKey (extractable: false) のため raw 取り出し不可。
  //   署名鍵は business/admin では K2、 personal では MEK から HKDF 派生される。
  //   Phase 7.3-A 以降 raw な MEK/K2 は session に存在しないため、 非 extractable な
  //   HKDF base CryptoKey (k2HkdfKey / mekHkdfKey) から署名 scalar を transient に再導出する。
  //   business/admin は k2HkdfKey を優先 (= 署名鍵が K2 由来であるため)。
  const hkdfBase = _session.k2Handle || _session.mekHkdfKey;
  if (!hkdfBase) {
    console.warn("[currentSigningPrivateKeyRaw] session に HKDF base key が無い");
    return null;
  }
  const { deriveSigningKeyFromHkdf } = await import("/lib/vault-crypto.js?v=0972c87e");
  const sk = await deriveSigningKeyFromHkdf(hkdfBase);
  return sk.privateKeyRaw;  // 32-byte big-endian scalar
}



// ---------------------------------------------------------------------------
// Phase 6.4: Tier resolution — current tier の qualifier を返す。
// /api/balance は { tier, companyId? } を含むので fetch して deriveAppNameTag
// に渡す qualifier 文字列を組み立てる。
// ---------------------------------------------------------------------------

/**
 * 現 tier に対応する App-Name qualifier 文字列を返す (未認証時は null = legacy)。
 * @returns {Promise<string|null>}
 */
export async function fetchCurrentTierQualifier() {
  if (!_session) return null;
  try {
    const r = await signedFetch("/api/balance", "GET", null, _session.signingState);
    const j = await r.json().catch(() => ({}));
    if (!j.ok) return null;
    // Phase 7.2-B (α): corp tier も legacy tag (null) を使う。
    //   corp::cid qualifier を使うと社員が Recovery 単独で unlock した時に検索リストに
    //   含まれず 404 になる。 envelope.m === "business" で識別できるため tag 分離は不要。
    if (j.tier === "corp") return null;
    if (j.tier === "private") return "private";
    if (j.tier === "paid") return "paid";
    if (j.tier === "free") return "free";
    return null;
  } catch {
    return null;
  }
}

/**
 * envelope の w.b[] と w.c[] から、指定 credIdHash の wrap を除去する。
 * UI 設定画面の「端末を削除」フローから呼ばれる。
 *
 * 注: この関数は MEK を変更しないので、削除した端末側に MEK のコピーが
 * すでに残っていた場合は依然として復号できる。完全な「無効化」は
 * Recovery Secret rotation (Case B) で MEK を再生成する必要がある。
 *
 * @param {string} credIdHash 削除する Passkey の credIdHash (16 文字 base64url)
 */
export async function removeCredentialFromEnvelopeUI(credIdHash) {
  if (!_session) throw new Error("locked — unlock first");
  if (!_session.lastEnvelope) throw new Error("session に直近 envelope がありません");
  const env = _session.lastEnvelope;
  const newW = {
    a: env.w.a,
    b: (env.w.b || []).filter(w => w.h !== credIdHash),
    c: (env.w.c || []).filter(w => w.h !== credIdHash),
  };
  // 何も削除できなかった場合 (= 該当 credIdHash の wrap が無かった) は no-op
  if (newW.b.length === (env.w.b || []).length && newW.c.length === (env.w.c || []).length) {
    return { txid: _session.latestTxId, removed: false };
  }
  const newEnvelope = { ...env, w: newW };
  const writeResult = await writeEnvelope(
    newEnvelope, (_session.outerKeyHandle ?? _session.outerKey ?? _session.outerKeyBytes), _session.appNameTag, _session.signingState,
    { expectedLatestTxId: _session.latestTxId, tier: _resolveCurrentTier() }  // sec-2026-07 報告3: 楽観ロック必須化（stale session からの credential-rotation 巻き戻し防止）
  );
  _session.lastEnvelope = newEnvelope;
  _session.latestTxId = writeResult.txid;
  _recordWrittenTxId(writeResult.txid);  // Phase 7.1-AI
  patchMeta({ latestTxId: writeResult.txid });
  return { txid: writeResult.txid, removed: true };
}

// ============================================================================
// Phase 7.2-B v2 admin/member helpers — K1 distribution + rotation
// ============================================================================

/** Admin: 未配布社員リストを取得 (= status="pending_k1")。 */
export async function listPendingEmployees() {
  if (!_session?.signingState) throw new Error("locked — unlock first");
  const r = await signedFetch("/api/corp/pending-employees", "GET", null, _session.signingState);
  const body = await r.json().catch(() => ({}));
  if (!r.ok || !body.ok) throw new Error(body?.error || "pending-employees failed");
  return body.members || [];
}

/** Admin: active 社員リスト (= K1 rotate 用)。 */
export async function listActiveEmployees() {
  if (!_session?.signingState) throw new Error("locked — unlock first");
  const r = await signedFetch("/api/corp/active-members", "GET", null, _session.signingState);
  const body = await r.json().catch(() => ({}));
  if (!r.ok || !body.ok) throw new Error(body?.error || "active-members failed");
  return body.members || [];
}

/** Admin: 現行 K1 version を取得。 */
export async function fetchK1Version() {
  if (!_session?.signingState) throw new Error("locked — unlock first");
  const r = await signedFetch("/api/corp/k1-version", "GET", null, _session.signingState);
  const body = await r.json().catch(() => ({}));
  if (!r.ok || !body.ok) throw new Error(body?.error || "k1-version failed");
  return body;
}

/**
 * Admin: 単一社員に K1 を ECIES wrap して upload。
 * @param {string} targetPkHash
 * @param {object} empPubKeyJwk  社員 pubkey
 * @param {Uint8Array} k1Bytes   配布する K1 (32B)
 * @param {number} k1Version     現行 K1 version
 */
export async function distributeK1ToMember(targetPkHash, empPubKeyJwk, k1Bytes, k1Version) {
  if (!_session?.signingState) throw new Error("locked — unlock first");
  const encK1Blob = await eciesWrapForRecipient(empPubKeyJwk, k1Bytes);
  const r = await signedFetch("/api/corp/upload-enc-k1", "POST",
    { pkHash: targetPkHash, encK1Blob, k1Version }, _session.signingState);
  const body = await r.json().catch(() => ({}));
  if (!r.ok || !body.ok) throw new Error(body?.error || "upload-enc-k1 failed");
  return body;
}

/**
 * Admin: 未配布社員全員に K1 を配布する高レベル wrapper。
 * Admin の vault に K1 が格納されている前提 (= vault.k1Current を _decodeAdminK1FromVault で transient に decode)。
 * v2 では admin の K1 は _session.k1 (Uint8Array) に保持される (今後)。
 */
export async function distributeK1ToAllPending(excludePkHashes = null) {
  if (!_session?.signingState) throw new Error("locked — unlock first");
  if (!_session?.businessMode && _session?.vault?.mode !== "business" && _session?.vault?.mode !== "admin") {
    throw new Error("admin/business mode session required");
  }
  // Phase 7.3-A.7e: admin K1 は vault.k1Current から transient に decode し、 全配布終了後に fill(0)。
  //   _session.k1 (raw 持続) を介さない設計 (= raw 残留撲滅)。
  const k1 = _decodeAdminK1FromVault();
  if (!k1) {
    throw new Error("vault に K1 がありません。Admin UI から K1 生成 → 配布を行ってください");
  }
  try {
    const verRec = await fetchK1Version().catch(() => ({ current: 1 }));
    const k1Version = verRec.current ?? 1;
    let pending = await listPendingEmployees();
    if (excludePkHashes && excludePkHashes.size) {
      // 退社処理直後の KV 伝播遅延で削除済み member が残ることがあるため除外
      pending = pending.filter((m) => !excludePkHashes.has(m.pkHash));
    }
    const results = [];
    for (const m of pending) {
      try {
        await distributeK1ToMember(m.pkHash, m.emp_pubkey, k1, k1Version);
        results.push({ pkHash: m.pkHash, ok: true });
      } catch (e) {
        console.error("[distribute] failed for", m.pkHash, e);
        results.push({ pkHash: m.pkHash, ok: false, error: e?.message });
      }
    }
    return results;
  } finally {
    k1.fill(0);  // raw を hygiene
  }
}

/** Member: 自分の emp_pub を server に登録 (= signup 直後 / 機種追加後)。 */
export async function registerMyEmpPubkey() {
  if (!_session?.signingState) throw new Error("locked — unlock first");
  // emp_pub は envelope に emp_pub field で乗っている (= caller がそれを渡す)
  const empPubKeyJwk = _session.lastEnvelope?.emp_pub;
  if (!empPubKeyJwk) throw new Error("session の lastEnvelope に emp_pub が無い");
  return _registerEmpPubkeyV2(empPubKeyJwk, _session.signingState);
}

// ============================================================================
// Phase 7.2-B v2 admin K1 management
// ============================================================================
// Admin の K1 は vault.k1 として base64url で保存される (32 byte ランダム値)。
// 通常 unlock 後に vault.k1 を session.k1 にロード、 distribute 操作時に使う。
// K1 値 rotate は admin が再生成 → 各社員に再配布で実装 (= Task #100)。

/**
 * Phase 7.3-A.7e: admin K1 を vault.k1Current から transient に decode する helper。
 *   raw Uint8Array が caller に返るが、 caller が即座に使って fill(0) する規律。
 *   _session.k1 を介さずに毎回 b64uDecode することで raw bytes の session 残留を撲滅。
 *
 * @returns {Uint8Array|null}  K1 raw 32B (caller が fill(0) 責任を持つ)
 */
function _decodeAdminK1FromVault() {
  if (!_session?.vault) return null;
  const b64u = _session.vault?.k1Current ?? _session.vault?.k1 ?? null;
  if (!b64u) return null;
  try { return b64uDecode(b64u); } catch { return null; }
}

/**
 * Phase 7.3-A.7e: 旧 version K1 を vault.k1History から transient に decode。
 * @param {number} version
 * @returns {Uint8Array|null}  raw 32B、 caller が fill(0) 責任
 */
function _decodeAdminK1HistoryEntry(version) {
  if (!_session?.vault) return null;
  const history = Array.isArray(_session.vault.k1History) ? _session.vault.k1History : [];
  const entry = history.find(e => e.version === version);
  if (!entry?.k1) return null;
  try { return b64uDecode(entry.k1); } catch { return null; }
}

/** Admin: session.k1 / k1History の状態を返す。 */
export function currentAdminK1Status() {
  if (!_session) return { unlocked: false };
  const vault = _session.vault;
  const isAdmin = vault?.mode === "admin";
  const k1Current = vault?.k1Current ?? vault?.k1 ?? null;  // legacy vault.k1 互換
  const k1Version = vault?.k1Version ?? (k1Current ? 1 : null);
  const k1History = Array.isArray(vault?.k1History) ? vault.k1History : [];
  return {
    unlocked: true,
    isAdmin,
    hasK1: !!k1Current,
    k1Version,
    historyCount: k1History.length,
    history: k1History.map(({ version, retiredAt }) => ({ version, retiredAt })),  // raw k1 は除外
    companyId: vault?.companyId ?? null,
  };
}

/**
 * Phase 7.2-B v2 — 廃業時 Business vault 復旧用: admin vault から K1 緊急 export payload を構築する。
 *
 * 出力は会社共通鍵 K1 (current + 全 history) のみを含む。 v1 時代の "server keypair"
 * (= envelope.ws を server が wrap する設計) は v2 で完全廃止されており、 ここでは出力しない。
 *
 * セキュリティ前提 (重要): K1 単体ではどの社員 vault も復号できない。
 *   real_MEK = HKDF(K1 ‖ K2) で K2 は各社員固有 (= 各社員の 2-of-3 factor から導出)。
 *   このファイルが流出しても、 攻撃者は各社員の Master / Passkey / Recovery のうち
 *   2 つを別途入手しない限り vault を 1 件も開けない。
 *
 * admin mode (= K1 平文を自分の vault に持つ) でのみ呼べる。
 *
 * @returns {{ companyId: string|null, k1Version: number|null,
 *             k1Current: string|null, k1History: Array<{version:number,k1:string,retiredAt?:string}> }}
 */
export function getAdminK1EmergencyExport() {
  if (!_session) throw new Error("locked — unlock first");
  const vault = _session.vault;
  if (vault?.mode !== "admin")
    throw new Error("admin mode のみで実行可能 (K1 平文は admin vault にのみ存在)");
  const k1Current = vault.k1Current ?? vault.k1 ?? null;  // legacy vault.k1 互換
  if (!k1Current)
    throw new Error("K1 が未生成です。 admin tab で「K1 を生成」を実行してください。");
  const k1Version = vault.k1Version ?? 1;
  const rawHistory = Array.isArray(vault.k1History) ? vault.k1History : [];
  // history は { version, k1 (b64u), retiredAt } をそのまま出力。
  //   過去 K1 version で書かれた envelope を復号できるよう全件含める。
  const k1History = rawHistory
    .filter((e) => e && typeof e.k1 === "string" && Number.isFinite(e.version))
    .map((e) => ({ version: e.version, k1: e.k1, retiredAt: e.retiredAt ?? null }));
  return {
    companyId: vault.companyId ?? null,
    k1Version,
    k1Current,            // b64u 32B
    k1History,            // [{ version, k1 (b64u), retiredAt }]
  };
}

/**
 * Phase 7.2-B v2 — 廃業時 emergency-restore tool 用: K1 を直接与えて Business vault を復号する。
 *
 * 通常 unlock (decryptVaultAuto) は server から enc_K1 を fetch → emp_priv で ECIES unwrap して
 * K1 を得る。 server が停止した廃業後はその経路が死ぬため、 admin が export した K1 を
 * 直接受け取り decryptVaultBusiness に渡す。 server / /api/* は一切呼ばない。
 *
 * セキュリティ: k1Bytes を与えても factors (2-of-3) が無ければ K2 wrap を開けず復号は失敗する。
 *   K1 は real_MEK の片方の材料に過ぎない。
 *
 * @param {object} envelope     business envelope (Arweave から取得 or 手動 upload した v5 inner envelope)
 * @param {object} factors      { password?, prfOutput?, recoveryMaterial?, credIdHash? } — 2-of-3
 * @param {Uint8Array} k1Bytes  32 byte raw K1 (envelope.k1Version に対応する version を選択済)
 * @returns {Promise<{ vault, path }>}
 */
export async function decryptBusinessVaultWithK1(envelope, factors, k1Bytes) {
  if (!envelope || envelope.m !== "business")
    throw new Error("business envelope expected");
  if (!(k1Bytes instanceof Uint8Array) || k1Bytes.length !== 32)
    throw new Error("k1Bytes must be 32 byte Uint8Array");
  // decryptVaultBusiness が K2 wrap (w.a/b/c) の解錠と HKDF(K1‖K2) → real_MEK → body 復号を行う。
  // factors が不足/誤りなら "no K2 wrap could be opened" を投げる (= false success なし)。
  // recovery fix: 災害復旧ツールは raw K1 をファイルから渡す。 K2 は handle (kek.unwrap_mek) で取り出し、
  //   mek 派生は K1Key.derive_business_mek_v2 (= 旧 deriveBits HKDF と bit-equivalent) で行われる。
  //   (旧 forceRawMek は K2 を一度 raw で取り出してから handle 化していただけなので撤去。)
  const result = await decryptVaultBusiness(envelope, factors, k1Bytes);
  return { vault: result.vault, path: result.path };
}

/**
 * Admin: K1 を新規生成 (= 初回) or rotation する。
 * - 既存 current が無ければ: version=1 で current を生成
 * - 既存 current があれば: current を k1History に push (retiredAt 付き) + 新 current を生成 (version++)
 */
export async function rotateOrCreateAdminK1() {
  if (!_session) throw new Error("locked — unlock first");
  if (_session.vault?.mode !== "admin") throw new Error("admin mode のみで実行可能");

  const v = _session.vault;
  const oldCurrent = v.k1Current ?? v.k1 ?? null;  // legacy vault.k1 も拾う
  const oldVersion = v.k1Version ?? (oldCurrent ? 1 : 0);
  let history = Array.isArray(v.k1History) ? [...v.k1History] : [];

  // rotation の場合、 旧 current を history に追加
  if (oldCurrent) {
    history.push({
      version: oldVersion,
      k1: oldCurrent,
      retiredAt: new Date().toISOString(),
    });
  }

  // 新 K1 生成
  const newK1 = crypto.getRandomValues(new Uint8Array(32));

  // #3: rotation は active 社員全員への再配布 + server version 同期まで一括で行う。
  //   1) active 社員を取得 → 各社員 emp_pubkey 宛てに newK1 を ECIES wrap
  //   2) /api/corp/rotate-k1 に distributions を POST → server が version++ +
  //      旧版 deprecated(14日TTL) + 各社員 enc_K1 を current に差し替え
  //   3) server の newVersion を権威として vault.k1Version に採用
  //   active 社員が 0 名 (= admin のみ) の場合は配布対象なし → ローカルのみ rotate
  //   (server rotate-k1 は空 distributions を拒否するため呼ばない)。
  let newVersion = oldVersion + 1;
  let distributedCount = 0;
  let activeMemberCount = 0;
  let skippedNoPubkey = 0;
  try {
    let members = [];
    try {
      members = await listActiveEmployees();
    } catch (e) {
      console.warn("[admin-k1-rotate] active 社員取得失敗 (ローカルのみ rotate):", e?.message || e);
    }
    activeMemberCount = members.length;
    const distributions = [];
    for (const m of members) {
      if (!m?.pkHash || !m?.emp_pubkey) { skippedNoPubkey++; continue; }
      try {
        const encK1Blob = await eciesWrapForRecipient(m.emp_pubkey, newK1);
        distributions.push({ pkHash: m.pkHash, encK1Blob });
      } catch (e) {
        console.error("[admin-k1-rotate] ECIES wrap 失敗 for", m.pkHash, e?.message || e);
        skippedNoPubkey++;
      }
    }
    if (distributions.length > 0) {
      // server-first: 配布 + version bump を commit してから local vault を更新する
      //   (= 配布が成功した K1 を admin の vault.k1Current に確定させる)。
      const r = await signedFetch("/api/corp/rotate-k1", "POST", { distributions }, _session.signingState);
      const body = await r.json().catch(() => ({}));
      if (!r.ok || !body.ok) throw new Error(body?.error || "rotate-k1 failed");
      newVersion = body.newVersion ?? newVersion;     // server を権威に
      distributedCount = body.distributedCount ?? distributions.length;
    }
    // else: 配布対象なし → ローカルのみ rotate (newVersion = oldVersion + 1)

    v.k1Current = b64uEncode(newK1);
    v.k1Version = newVersion;
    v.k1History = history;
    // legacy field を残置すると schema 混乱するので削除
    if ("k1" in v) delete v.k1;
    // Phase 7.3-A.7e: _session.k1 は raw 保持を廃止。 k1Version のみ session に保持。
    _session.k1Version = newVersion;

    await saveVault(_session.vault);
  } finally {
    newK1.fill(0);  // raw を即破棄 (vault.k1Current に b64u で永続化済)
  }
  return {
    ok: true,
    k1Version: newVersion,
    wasRotation: !!oldCurrent,
    historySize: history.length,
    distributedCount,
    activeMemberCount,
    skippedNoPubkey,
  };
}

/** 後方互換: 旧 API 名を残す (= UI 側で使い続けても良いように)。 */
export const generateAndSaveAdminK1 = rotateOrCreateAdminK1;

/** Admin: 履歴から特定 version の K1 を削除する。 */
export async function deleteAdminK1FromHistory(version) {
  if (!_session) throw new Error("locked — unlock first");
  if (_session.vault?.mode !== "admin") throw new Error("admin mode のみで実行可能");
  const v = _session.vault;
  if (!Array.isArray(v.k1History)) throw new Error("K1 history が空です");
  const idx = v.k1History.findIndex((e) => e.version === version);
  if (idx === -1) throw new Error(`version ${version} は history に存在しません`);
  v.k1History.splice(idx, 1);
  // Phase 7.3-A.7e: _session.k1History は廃止 (= vault.k1History から transient decode)
  await saveVault(_session.vault);
  return { ok: true, removedVersion: version, remainingCount: v.k1History.length };
}

/**
 * Admin: 過去 K1 を特定社員に再配布する (= 14 日 TTL で server に restore)。
 * @param {string} targetPkHash
 * @param {number} version  history 内の version
 */
export async function restorePastK1ToMember(targetPkHash, version) {
  if (!_session) throw new Error("locked — unlock first");
  if (_session.vault?.mode !== "admin") throw new Error("admin mode のみで実行可能");
  // Phase 7.3-A.7e: vault.k1History から transient decode (= raw 残留撲滅)
  const oldK1 = _decodeAdminK1HistoryEntry(version);
  if (!oldK1) throw new Error(`version ${version} の K1 が admin vault history にありません`);

  try {
    // 社員 pubkey を server から取得
    const pkr = await signedFetch(`/api/corp/member-pubkey?pkH=${encodeURIComponent(targetPkHash)}`, "GET", null, _session.signingState);
    const pj = await pkr.json().catch(() => ({}));
    if (!pkr.ok || !pj.ok || !pj.emp_pubkey) throw new Error(pj?.error || "member-pubkey 取得失敗");

    // ECIES wrap with old K1
    const encK1Blob = await eciesWrapForRecipient(pj.emp_pubkey, oldK1);

    // server に restore (= 過去 version 復活)
    const r = await signedFetch("/api/corp/admin/restore-k1", "POST",
      { pkHash: targetPkHash, version, encK1Blob }, _session.signingState);
    const body = await r.json().catch(() => ({}));
    if (!r.ok || !body.ok) throw new Error(body?.error || "restore-k1 failed");
    return body;
  } finally {
    oldK1.fill(0);  // raw を hygiene
  }
}

// Phase 7.3-A.7e: _hydrateAdminK1FromVault / _hydrateAdminK1HistoryToSession は廃止。
//   raw K1 を _session に持続的に保管しない設計に変更。
//   K1 が必要な操作は _decodeAdminK1FromVault() / _decodeAdminK1HistoryEntry(version)
//   で transient に decode → 使用 → fill(0) する規律で動作する。
//   k1Version (= 番号) のみ session に保持。 raw bytes は session 不在。

/** 既存 distributeK1ToAllPending の前提条件チェックを助ける wrapper。 */
export async function distributeK1ToAllPendingSafe(excludePkHashes = null) {
  if (!_session) throw new Error("locked — unlock first");
  if (_session.vault?.mode !== "admin") throw new Error("admin mode のみで実行可能");
  // Phase 7.3-A.7e: _hydrateAdminK1FromVault 廃止 (= raw K1 を session に置かない設計)
  const k1Status = currentAdminK1Status();
  if (!k1Status?.hasK1) throw new Error("K1 が未生成です。 先に「K1 を生成」を押してください");
  return distributeK1ToAllPending(excludePkHashes);
}

/**
 * Phase 7.2-B v2.2: k1Pending mode から通常 mode へ transition する。
 * member が unlock した後 (= signup 直後 + admin の K1 配布完了後の初 unlock) に呼ぶ。
 * - server から自分用 enc_K1 を fetch
 * - ECIES unwrap で K1 取得
 * - body を HKDF(K1, K2) で再暗号化
 * - envelope.k1Pending を削除
 * - saveVault で Arweave に書込
 *
 * 戻り値: { transitioned: bool, reason?: string, k1Version?: int }
 */
export async function tryTransitionFromPending() {
  if (!_session) throw new Error("locked — unlock first");
  if (!_session.lastEnvelope?.k1Pending) {
    return { transitioned: false, reason: "not_pending" };
  }
  // handle 一本化: k2Handle + empPrivHandle が必須 (CryptoKey/raw 経路は廃止、 fallback 無し)。
  if (!_session.k2Handle || !_session.empPrivHandle) {
    return { transitioned: false, reason: "missing_keys" };
  }
  let encK1;
  try {
    encK1 = await _fetchEncK1V2(_session.signingState);
  } catch (e) {
    if (e.code === "pending_k1_distribution") {
      return { transitioned: false, reason: "k1_pending" };
    }
    throw e;
  }
  // handle 一本化: empPrivHandle で ECIES → K1Key handle を直接生成 (生 K1 不在、 fallback 無し)。
  const _newK1Handle = await eciesUnwrapToK1Handle(_session.empPrivHandle, encK1);
  if (_session.k1Handle && typeof _session.k1Handle.free === "function") {
    try { _session.k1Handle.free(); } catch (_) {}
  }
  _session.k1Handle = _newK1Handle;
  // mek 派生: K1Key.derive_business_mek_v2(k2Handle) を WASM 内で実行 (生 K1/K2 不在)。
  const _enc = new TextEncoder();
  const _info = _enc.encode("mek-business-v2");
  const realMekKey = _session.k1Handle.derive_business_mek_v2(_session.k2Handle, _info);
  const realMekHkdfKey = _session.k1Handle.derive_business_mek_v2(_session.k2Handle, _info);  // 同 bytes、 別 handle
  _session.mekKey = realMekKey;
  _session.mekHkdfKey = realMekHkdfKey;
  _session.k1 = null;
  _session.k1Version = encK1.k1Version ?? 1;
  // envelope.k1Pending を削除 → saveVault の新 envelope に引き継がれない
  if (_session.lastEnvelope) {
    delete _session.lastEnvelope.k1Pending;
  }
  await saveVault(_session.vault);
  return { transitioned: true, k1Version: _session.k1Version };
}

/**
 * #3: K1 rotation 後の社員 vault 自己治癒 transition。
 *   現在 session の body は (version-aware unlock により) 旧 K1 mek で開かれている場合がある。
 *   server 現行 version が body version より新しければ、 現行 K1 で mek を再導出し body を
 *   再暗号化して保存する (= envelope.k1Version も現行に更新)。 records (attachments) の
 *   再暗号化は別途 migrateAllRecordsToCurrentK1 (移行バナー) が担当する。
 *   handle 一本化前提 (k2Handle + empPrivHandle 必須、 fallback 無し)。
 */
export async function tryTransitionK1Version() {
  if (!_session) throw new Error("locked — unlock first");
  if (_session.lastEnvelope?.m !== "business") return { transitioned: false, reason: "not_business" };
  if (_session.lastEnvelope?.k1Pending) return { transitioned: false, reason: "pending" };  // pending は別経路
  if (!_session.k2Handle || !_session.empPrivHandle) return { transitioned: false, reason: "missing_keys" };
  let encK1;
  try {
    encK1 = await _fetchEncK1V2(_session.signingState);  // current
  } catch (e) {
    if (e.code === "pending_k1_distribution") return { transitioned: false, reason: "k1_pending" };
    throw e;
  }
  const currentVer = encK1.k1Version ?? 1;
  const bodyVer = _session.k1Version ?? 1;
  if (currentVer <= bodyVer) return { transitioned: false, reason: "already_current", k1Version: bodyVer };
  // 現行 K1 で mek を再導出 → body を現行 mek で再暗号化保存。
  const newK1Handle = await eciesUnwrapToK1Handle(_session.empPrivHandle, encK1);
  if (_session.k1Handle && typeof _session.k1Handle.free === "function") {
    try { _session.k1Handle.free(); } catch (_) {}
  }
  _session.k1Handle = newK1Handle;
  const _info = new TextEncoder().encode("mek-business-v2");
  const newMekKey = newK1Handle.derive_business_mek_v2(_session.k2Handle, _info);
  const newMekHkdfKey = newK1Handle.derive_business_mek_v2(_session.k2Handle, _info);  // 同 bytes、 別 handle
  if (_session.mekKey && typeof _session.mekKey.free === "function") { try { _session.mekKey.free(); } catch (_) {} }
  if (_session.mekHkdfKey && typeof _session.mekHkdfKey.free === "function") { try { _session.mekHkdfKey.free(); } catch (_) {} }
  _session.mekKey = newMekKey;
  _session.mekHkdfKey = newMekHkdfKey;
  _session.k1Version = currentVer;
  // saveVault が body を _session.mekKey (= 現行 K1 mek) で再暗号化し、 envelope.k1Version=currentVer を刻む。
  await saveVault(_session.vault);
  return { transitioned: true, fromVersion: bodyVer, k1Version: currentVer };
}

// ============================================================================
// Phase 7.2-B v2.5 / 7.3-A.5: K1 migration helpers
// ----------------------------------------------------------------------------
// K1 rotation 後、 旧 K1 で wrap された records BEK / chunks CEK を新 real_MEK で
// re-wrap する。 ファイル本体 (= Arweave 上の ciphertext) は不変、 wrap 形式だけ更新。
// vault envelope の save 1 回で完了。
// ============================================================================

/**
 * Phase 7.2-B v2.5: 現行 K1 と異なる version で wrap された鍵（ファイル・2段階認証）の数。
 * UI で「過去 K1 で暗号化された N 件」 banner 表示用。
 * 2026-10-28: vault.records は schema v3 ではオブジェクト（{active, chunks, ...}）なのに配列として
 *   反復していて例外になっていた。 vault-crypto.js の走査（Case B と同じ方式）に任せ、 TOTP も数える。
 */
export function countRecordsNeedingK1Migration() {
  if (!_session?.vault) return 0;
  if (currentVaultMode() !== "business") return 0;
  const curVer = _session.k1Version;
  if (curVer == null) return 0;
  // 2026-11-19: v3 のアーカイブ (中のファイル鍵が古い K1 版のままかもしれない) も、 確かめるまで数える
  //   K1 の版がサーバーに無くて待っている chunk (k1Unavailable) は数えない (お知らせが消えなくなるため)
  return Math.max(0, countBusinessSecretsNeedingK1Migration(_session.vault, curVer) - chunksWaitingForK1(_session.vault, curVer))
    + _legacyChunksNeedingCheck(_session.vault);
}

/**
 * Phase 7.2-B v2.5: 過去 K1 で wrap された records BEK / chunks CEK と 2段階認証の秘密キーを一括 re-wrap。
 * 旧 real_MEK（_getRealMekForVersion の MekKey handle）で unwrap → 現行 real_MEK で wrap →
 * metadata 更新 (k1Version)。 最後に saveVault 1 回。 詳細は rewrapBusinessSecretsToCurrentK1。
 *
 * @returns {Promise<{migrated: number, total: number, skipped: number}>}
 */
export async function migrateAllRecordsToCurrentK1() {
  if (!_session) throw new Error("locked — unlock first");
  if (currentVaultMode() !== "business") return { migrated: 0, total: 0, skipped: 0 };
  const curVer = _session.k1Version;
  if (curVer == null) throw new Error("session に k1Version がありません");

  // Phase 7.3-A.9 part 2 → Stage 2 A-3: 現行 real_MEK は MekKey handle (_session.mekKey) のみ。
  const newRealMek = _session.mekKey;
  if (!newRealMek) throw new Error("session に mekKey が無い");
  // 2026-11-19: v3 のアーカイブの記録のうち、 記録した K1 版でファイル鍵がほどけるものを active に戻す
  //   (その版がサーバーから消えると開けなくなるため。 戻したものはこのあと現行 K1 で包み直される)。
  //   一時的に読めなければ止める (archive_transient)。
  //   チャンク鍵がほどけない chunk (lost) は wrappedCEKUnopenable に移し、 お知らせに数え続けないようにする。
  const prep = await _prepareArchivesForKeyChange(_session.vault, { markLostKeys: true });
  if (prep.changed) {
    _replaceSessionVaultContents(prep.vault);
    _session.archive = null;
  }
  const r = await rewrapBusinessSecretsToCurrentK1(
    _session.vault, curVer, (v) => _getRealMekForVersion(v), newRealMek);
  const migrated = r.counts.bek + r.counts.cek + r.counts.totp;
  const { total, skipped } = r;

  if (migrated > 0 || prep.changed) {
    await saveVault(_session.vault);
  }
  return { migrated, total, skipped, unsealed: prep.moved };
}


// ---------------------------------------------------------------------------
// TOTP（2段階認証コード）— docs/totp-spec.md
//   entry.totp.wrapped を現行の vault 鍵（_session.mekKey）で包む / ほどく。
//   TotpKey handle は使ったらすぐ free し、セッションには残さない。
//   Business で古い k1Version のときに包んだものは _getRealMekForVersion の handle を使う
//   （session cache 共有なので free しない）。
//   鍵が変わるときの包み直し（spec §3.3）: Personal の Recovery 再発行 Case B は
//   rewrapVaultSecretsForNewMek、 Business の K1 ローテーション後は migrateAllRecordsToCurrentK1
//   （rewrapBusinessSecretsToCurrentK1）。
// ---------------------------------------------------------------------------
import {
  totpKeyFromBase32ViaRust,
  wrapTotpWithMekHandle,
  unwrapTotpWithMekHandle,
  countBusinessSecretsNeedingK1Migration,
  rewrapBusinessSecretsToCurrentK1,
} from "/lib/vault-crypto.js?v=0972c87e";

/**
 * 登録時: Base32 の秘密キーを TotpKey にして、現行の vault 鍵で包む。
 * @param {string} base32
 * @param {string} entryId  AAD に入るエントリ ID（保存先エントリの id と一致させること）
 * @returns {Promise<{ iv: string, ct: string, k1Version: number|null }>}  iv / ct は base64url
 */
export async function wrapTotpSecretForEntry(base32, entryId) {
  if (!_session?.mekKey) throw new Error("wrapTotpSecretForEntry: drive is locked");
  const totpKey = await totpKeyFromBase32ViaRust(base32);
  if (!totpKey) throw new Error("wrapTotpSecretForEntry: Rust crypto core unavailable");
  try {
    const { iv, ct } = wrapTotpWithMekHandle(_session.mekKey, totpKey, entryId);
    return {
      iv: b64uEncode(iv),
      ct: b64uEncode(ct),
      k1Version: isBusinessMode() ? (_session.k1Version ?? null) : null,
    };
  } finally {
    totpKey.free();
  }
}

/**
 * entry.totp のいまのコードを返す（秘密キーは Rust の中でほどいてすぐ破棄）。
 * @param {object} entry  vault.entries[] の要素（entry.id と entry.totp を使う）
 * @param {number} [nowMs]
 * @returns {Promise<string>}
 */
export async function totpCodeForEntry(entry, nowMs = Date.now()) {
  const t = entry?.totp;
  if (!t?.wrapped?.ct || !t?.wrapped?.iv) throw new Error("totpCodeForEntry: entry has no totp");
  if (!_session?.mekKey) throw new Error("totpCodeForEntry: drive is locked");
  let mekKey = _session.mekKey;
  if (isBusinessMode() && t.k1Version != null && t.k1Version !== (_session.k1Version ?? 1)) {
    mekKey = await _getRealMekForVersion(t.k1Version);
  }
  const totpKey = unwrapTotpWithMekHandle(mekKey, b64uDecode(t.wrapped.ct), b64uDecode(t.wrapped.iv), entry.id);
  try {
    return totpKey.code(nowMs / 1000, t.period ?? 30, t.digits ?? 6, t.algorithm ?? "SHA1");
  } finally {
    totpKey.free();
  }
}

/**
 * ほかの認証アプリへ移すときだけ: entry.totp の秘密キーを Base32 で返す（docs/totp-spec.md §6）。
 * 呼ぶのは app-main の本人確認つきの QR 表示 (openTotpExport) だけ。結果は表示したら捨てる。
 * @param {object} entry  vault.entries[] の要素
 * @returns {Promise<string>}
 */
export async function exportTotpSecretForEntry(entry) {
  const t = entry?.totp;
  if (!t?.wrapped?.ct || !t?.wrapped?.iv) throw new Error("exportTotpSecretForEntry: entry has no totp");
  if (!_session?.mekKey) throw new Error("exportTotpSecretForEntry: drive is locked");
  let mekKey = _session.mekKey;
  if (isBusinessMode() && t.k1Version != null && t.k1Version !== (_session.k1Version ?? 1)) {
    mekKey = await _getRealMekForVersion(t.k1Version);
  }
  const totpKey = unwrapTotpWithMekHandle(mekKey, b64uDecode(t.wrapped.ct), b64uDecode(t.wrapped.iv), entry.id);
  try {
    if (typeof totpKey.export_base32 !== "function") throw new Error("exportTotpSecretForEntry: Rust crypto core is too old");
    return totpKey.export_base32();
  } finally {
    totpKey.free();
  }
}
