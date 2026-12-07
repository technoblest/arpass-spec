console.log("[arpass] build: provision intent:// button 2026-06-29b");
// Phase 7.0w-AP fix.4 priming: rs-from-paper を deferSave + scheduleSave に
// Phase 7.0w-AH cache-bust priming: vault-crypto.js / vault-client.js が更新されたが
// app-main.js content 不変だと ?v= hash が変わらず古いキャッシュが残るため、
// このコメントで content を変えて hash を強制更新する。
// ============================================================================
// lib/app-main.js
//
// Extracted from inline <script type="module"> in app.html
// to allow CSP `script-src 'self'` (no `unsafe-inline`) and achieve
// SecurityHeaders.com A+ / Mozilla Observatory A+.
//
// DO NOT add inline JS back to app.html. Add to this file instead.
// ============================================================================

import {
  // session / current-state helpers
  isUnlocked,
  currentVault,
  currentLatestTxId,
  currentRestoredFromHistory,
  retryLatestForRestoredSession,
  currentCredIdHash,
  hasRecoveryInSession,
  lockSession,
  // top-level flows
  createVault,
  createHwkeyVault,
  addHwkeyDevice,
  // Phase 7.5Z: 端末追加コード (Android Chrome picker bug 救済)
  encodeDeviceAddCode,
  decodeDeviceAddCode,
  unlockWithPasswordAndPasskey,
  // 2026-11-09 素早い解錠 (段階 2: iPhone の自動入力)
  afterUnlockQuickUnlock,
  enrollQuickUnlock,
  declineQuickUnlockOffer,
  enableQuickUnlockWithMaster,
  enableQuickUnlockHeld,
  verifyCurrentMaster,
  masterCopyStatus,        // 2026-11-15: ドライブの中のマスターの写し
  revealMasterCopy,
  setMasterCopyNow,
  removeMasterCopyNow,
  disableQuickUnlockHere,
  listQuickUnlockDevices,
  renameQuickUnlockDevice,
  revokeQuickUnlockDevice,
  revokeAllQuickUnlock,
  quickUnlockStatus,
  quickUnlockAvailableHere,
  unlockWithQuick,
  corpAdminSetQuickUnlockUI,
  unlockWithHwkey,
  hwkeyAuthenticate,
  hwkeyAuthenticateForUnlock,
  hwkeyReauthNamed,
  unlockWithHwkeyAuthed,
  refreshFromServerLatest,
  unlockWithPasswordAndRecovery,
  unlockWithPasskeyAndRecovery,
  saveVault,
  addCredentialOnThisDevice,
  changePasswordUI,
  reissueRecovery_caseA,
  reissueRecovery_caseB,
  canReplaceAllCredentials,
  newReplacementRecovery,
  replaceAllCredentialsUI,
  signalOldPasskeysGone,
  pendingMigrationStatus,
  resumePendingMigrationUI,
  takeMigrationVoucherNotice,
  takeProfileSwitchNotice,   // 2026-11-21
  recoveryLeakNoticeForSession,        // 2026-11-20: Recovery の漏れの知らせ
  dismissRecoveryLeakNoticeForSession,
  knownRecoveryLeakNotice,
  getBalanceUI,
  checkoutSessionUI,
  corpInfoUI,
  ensureAdminCorpKeypair,
  corpJoinUI,
  corpLeaveUI,
  corpSlotCreateUI,
  corpSlotRevokeUI,
  corpSlotRegenerateUI,
  removeEmployeeUI,
  refreshTierQualifier,
  // Phase 7.0e: Records (電子書類保管)
  addRecordUI,
  fetchRecordFileUI,
  normalizeCounterparty,
  // Phase 7.0g: 訂正/削除/履歴
  correctRecordUI,
  deleteRecordUI,
  getRecordHistory,
  getCurrentRecords,
  // Phase 7.0i: chunks overflow
  sealOldestChunkUI,
  loadArchivedRecordsUI,       // 2026-11-19: アーカイブした記録を読む
  archivedRecordsStatus,
  settlePendingChunksUI,
  // Phase 7.0w-AP: Recovery 表示用 helpers
  getDecryptedRecoveryFromVault,
  setRecoverySecretInSession,
  injectEncryptedRecoveryNow,
  authenticateWithPasskey,
  // Phase 7.1: Business mode helpers
  currentVaultMode,
  isPersonalMode,
  isBusinessMode,
  isAdminMode,
  currentCompanyId,
  adminPublicKeyRaw,
  currentSigningPrivateKeyRaw,
  decryptEmployeeRecoveryUI,
  addEmployeeUI,
  corpRelaySendUI,
  corpRelayInboxUI,
  corpRelayAckUI,
  corpAdminDeviceAddCodeCreateUI,
  corpAdminSetIpPolicyUI,
  corpAuditPushUI,
  corpAuditPullUI,
  corpAuditAckUI,
  corpDeviceAddRedeemUI,
  corpRelayInboxWithStateUI,
  corpRelayAckWithStateUI,
  generateEphemeralSigningState,
  corpDeviceRequestCreateUI,
  corpDeviceRequestPollUI,
  corpAdminInboxUI,
  corpAdminApproveUI,
  corpAdminDenyUI,
  // === Phase 7.2-B v2: admin K1 配布 ===
  listPendingEmployees,
  listActiveEmployees,
  fetchK1Version,
  distributeK1ToMember,
  distributeK1ToAllPending,
  distributeK1ToAllPendingSafe,
  generateAndSaveAdminK1,
  rotateOrCreateAdminK1,
  deleteAdminK1FromHistory,
  restorePastK1ToMember,
  currentAdminK1Status,
  getAdminK1EmergencyExport,
  registerMyEmpPubkey,
  tryTransitionFromPending,
  countRecordsNeedingK1Migration,
  migrateAllRecordsToCurrentK1,
  hasAndroidProvision,
  fireAndroidProvision,
  androidProvisionKey,
  iapVerifyApple,
  iapVerifyGoogle,
} from "/lib/vault-client.js?v=3b341042";
import { enableEmergencyPad } from "/lib/vault-client.js?v=3b341042";
import {
  generatePassword,
  passwordStrength,
  isPasskeySupported,
  isSecureContextOk,
  isPRFCapable,
  generateRecoverySecret,
  parseRecoverySecret,
  b64uDecode,
  b64uEncode,
  // Phase 7.1: Business mode crypto helpers
  eciesEncrypt,
  eciesDecrypt,
  publicKeyFingerprint,
  ensureRustCrypto,
} from "/lib/vault-crypto.js?v=0972c87e";
// Phase 6.7: Auto-save debounce — entry CRUD で連続書込を bundle し ~5x コスト削減
import {
  initSaveDebounce,
  scheduleSave,
  flush as flushSaveDebounce,
  getStatus as getSaveStatus,
  clearPending as clearSavePending,
  resolveConflictOverwrite,
  resolveConflictDiscardLocal,
  resolveConflictCancel,
  getPendingConflict,
  snoozeConfirm,
  markClean as markVaultClean,
  markWritten as markVaultWritten,
  writeOnly as writeOnlyThis,
  discardPending,
  getCleanVaultJson,
} from "/lib/save-debounce.js?v=0700d8a9";
import {
  readMeta,
  writeMeta,
  clearMeta,
  signedFetch,
  getTxStatus as getTxStatusReal,
} from "/lib/client-auth.js?v=957c4e77";
import {
  initI18n,
  mountLangPicker,
  t as i18n_t,
  getStripeLocale,
  getStripeCurrency,
  onLangChange,
  formatPrice as i18n_formatPrice,
  getLang as i18n_getLang,
} from "/lib/i18n.js?v=e28daf5a";
// Phase 7.5L: app.html でも SW 登録 + 自動更新検知 (= cache クリア不要化)
import { registerServiceWorker, keepClearOfUpdateBanner } from "/lib/pwa-install.js?v=bb93c40c";
// TOTP Phase 1: otpauth の読み取りのみ (docs/totp-spec.md)
import { isTotpUiEnabled, parseTotpInput, secondsRemaining, isMigrationInput, parseMigrationInput, buildOtpauthUri } from "/lib/totp.js?v=3c789b7f";
// TOTP: 秘密キーを包む / コードを出すのは vault-client 経由（同じ WASM インスタンスの MekKey を使うため）。
//   specifier は上の vault-client.js の import と完全に同じにすること（別インスタンスになると _session が分かれる）
import { wrapTotpSecretForEntry, totpCodeForEntry, exportTotpSecretForEntry } from "/lib/vault-client.js?v=3b341042";
import { displayLabel, getActiveProfileId as _getActiveProfileIdForDice, listProfiles as _listProfilesForUnlock } from "/lib/profiles.js?v=3b8088da";
// ほかのパスワード管理アプリの CSV の読み取り（ブラウザの中だけ。サーバーには送らない）
import { CSV_MAX_BYTES, readCsvFileBytes, parsePasswordCsv, urlHost } from "/lib/csv-import.js?v=b99b7097";
// Android TWA: 自動入力の初期設定カード。読み込み時に起動 URL の twa_* (アプリから渡る設定状態) を外す。
import { initAndroidAutofillSetup } from "/lib/android-autofill-setup.js?v=2493873d";
// 2026-11-08: マスターをダイスの言葉 (8 語。2026-11-09 に 7 語から変えた) で作る・入れる (設計書 6 章)
import { mountMasterInput, mountMasterCreate, masterQrText, prepareMasterPaper, clearMasterMemo, masterForDisplay } from "/lib/dicewords-ui.js?v=6bbd8b3f";
registerServiceWorker();
const _androidAutofillSetup = initAndroidAutofillSetup({
  t: (k) => i18n_t(k),
  toast: (msg, type) => toast(msg, type),
  hasProvision: () => hasAndroidProvision(),
  provisionKey: () => androidProvisionKey(),
  fireProvision: () => fireAndroidProvision(),
  onLangChange,
});

// i18n は非ブロッキングで初期化する。
// Safari で fetch がスローな場合などに await initI18n() を top-level で呼ぶと
// app.html の他の全コード (unlock 等) がブロックされて画面が止まって見えるため、
// 初期化は fire-and-forget。失敗しても app 本体は動き続ける。
// 2026-07-12: initI18n は辞書 fetch が失敗しても resolve する (dict 空のまま) ため、
//   ロード成否を t() の key-echo で検査し、失敗時は 8 秒間隔でリトライする。
//   不安定な回線で「辞書が空のまま永遠に英語フォールバック」になるのを防ぐ。
// 2026-07-12: profile picker は JS がラベルを文字列として焼き込む方式 (data-i18n では
//   ない) ため、辞書ロード前に描画されるとフォールバック表示のまま残る。辞書ロード
//   完了・言語切替のタイミングで picker が表示中なら再描画する。
async function _rerenderPickerIfVisible(reason) {
  try {
    const v = document.getElementById("view-profile-picker");
    if (!v || v.classList.contains("hidden")) return;
    const profMod = await import("/lib/profiles.js?v=3b8088da");
    console.log("[i18n] " + reason + " — re-rendering profile picker labels");
    _renderProfilePicker(profMod.listProfiles(), !!_inviteCode);
  } catch (e) {
    console.warn("[i18n] picker re-render failed:", e?.message);
  }
}

function _initI18nWithRetry(attempts = 6) {
  initI18n()
    .then(() => {
      mountLangPicker("#header-lang", { compact: false });
      const probe = "app.toast.vault_created";
      if (i18n_t(probe) === probe && attempts > 0) {
        console.warn("[i18n] dict empty after init — retrying in 8s (" + attempts + " left)");
        setTimeout(() => _initI18nWithRetry(attempts - 1), 8000);
      } else {
        console.log("[i18n] dictionary ready (lang=" + (i18n_getLang?.() || "?") + ")");
        _rerenderPickerIfVisible("dictionary loaded");
        try { _applyIOSShellDeviceText(); } catch (_) {}
      }
    })
    .catch(err => {
      console.warn("[i18n] init failed:", err);
      if (attempts > 0) setTimeout(() => _initI18nWithRetry(attempts - 1), 8000);
    });
}
_initI18nWithRetry();
onLangChange(() => { _rerenderPickerIfVisible("language changed"); try { _applyIOSShellDeviceText(); } catch (_) {} });

// Phase 7.1-G: 招待 URL ?invite=<code> 検出 — Business mode signup の triggers
// Phase 7.1-AE.2: let 化 — 「📲 会社員: コードで参加」 から手動入力したコードを
//   後から代入できるようにする。これがないと _inviteCode = c.toUpperCase() が
//   silent TypeError で死に、create view に遷移しないバグ (Yamaki 報告)。
let _inviteCode = (() => {
  try {
    const u = new URL(location.href);
    const code = u.searchParams.get("invite");
    return code ? String(code).trim().toUpperCase() : null;
  } catch { return null; }
})();

// Phase 7.1-G: 招待 URL を持って来た時、create view に inviteBanner を表示
// Phase 7.1-AF: business mode が一目で分かる目立つ banner + signup view UI 全体を会社員モード化
function _renderInviteBanner() {
  if (!_inviteCode) return;
  const createView = document.getElementById("view-create");
  if (!createView) return;
  let banner = document.getElementById("invite-banner");
  if (banner) banner.remove();  // 再描画

  banner = document.createElement("div");
  banner.id = "invite-banner";
  banner.style.cssText = "background: linear-gradient(135deg, #FEF3C7 0%, #FDE68A 100%); border: 2px solid #F59E0B; padding: 14px 16px; border-radius: 8px; margin-bottom: 18px; line-height: 1.6;";
  banner.innerHTML = `
    <div style="font-size: 16px; font-weight: 700; margin-bottom: 6px; color: #92400E;">
      🏢 ${i18n_t("app.business_signup.banner_heading") || "会社員モードで登録"}
    </div>
    <div style="font-size: 13px; color: #1E293B;">
      ${i18n_t("app.business_signup.banner_code_label") || "招待コード"}: <code style="background: #fff; padding: 2px 6px; border-radius: 3px; font-family: ui-monospace, monospace; font-size: 12px;">${_inviteCode}</code>
    </div>
    <div style="font-size: 12px; color: #44403C; margin-top: 8px; line-height: 1.5;">
      ${i18n_t("app.business_signup.banner_explainer_html") || "・あなたの Recovery は <strong>自動的に admin に送信</strong> されます (= admin が一括管理する設計)。<br>・Recovery を画面に表示することはありません。マスターパスワードだけ覚えてください。<br>⚠ <strong>admin が一度アプリを開いている必要</strong>があります。エラーが出たら admin に「admin タブを開いて」と依頼してください。"}
    </div>
  `;
  const heading = createView.querySelector(".auth-card");
  heading?.insertBefore(banner, heading.firstChild);

  // Phase 7.1-AF: signup view の他の要素も business mode に合わせて切替
  _applyBusinessSignupUI();
}

// Phase 7.1-AF: business mode signup の時、 view-create の各要素を切替
function _applyBusinessSignupUI() {
  const isBusiness = !!_inviteCode;
  // heading
  const heading = document.querySelector('#view-create h1 span[data-i18n="app.create.heading"]');
  if (heading) heading.textContent = isBusiness
    ? (i18n_t("app.create.business_heading") || "🏢 会社員として登録")
    : (i18n_t("app.create.heading") || "Arpass を始める");
  // existing-user-hint (個人/admin 用、社員には混乱するので hide)
  const exHint = document.getElementById("create-existing-user-hint");
  if (exHint) exHint.classList.toggle("hidden", isBusiness);
  // create-btn label
  const btn = document.getElementById("create-btn");
  if (btn) btn.textContent = isBusiness
    ? (i18n_t("app.create.business_button") || "会社の Vault を作成")
    : (i18n_t("app.create.button") || "セキュアドライブを作成");
  // signup_bonus hint (個人/admin 専用、社員は free 扱いなので非表示)
  const bonusHint = document.querySelector('#view-create p[data-i18n="app.create.hint_signup_bonus"]');
  if (bonusHint) bonusHint.classList.toggle("hidden", isBusiness);
  // 下部の '📲 この端末を追加登録する' リンク (= 既存個人 vault 用、社員には不要)
  const restoreSection = document.getElementById("goto-restore-link")?.closest("div");
  if (restoreSection) restoreSection.classList.toggle("hidden", isBusiness);
}



// vault-client が _session を保持しているので、署名状態を取り出すための小さな
// アクセサを加える。本当は vault-client から expose するのが綺麗だが、互換シム
// 層に置くのが簡単 (ここに集約)。
function _getSigningStateOrNull() {
  // signedFetch は signingState パラメータ必須なので、unlock 後に取れるよう
  // vault-client の内部から借りる。currentVault() 等は export されているが、
  // signingState は currently 公開してない → 簡易解として、signedFetch を
  // 直接使うのではなく、内部に直接 fetch + 署名する方が早い。
  // ここでは vault-client の getBalanceUI() / saveVault() が内部で signing
  // state を使っているので、その経路を踏襲する形で /api/checkout も
  // vault-client から呼ぶようにすべき。
  return null;
}

// ---------------------------------------------------------------------------
// v5 cutover compatibility shims
// 旧 app.html が使っていた API のうち、v5 で姿を変えたものを薄く包む。
// 大規模 UI リライト前のブリッジ層。
// ---------------------------------------------------------------------------

// hasVaultIdentity → localStorage に v5 メタ (appNameTag) があるか
// envelope v7 (2026-05-24): outerKey は localStorage に保存しなくなったため
//   appNameTag の有無で判定する (appNameTag は秘密でなく meta に残置)
function hasVaultIdentity() {
  const m = readMeta();
  return !!(m && (m.appNameTag || m.vaultId));  // vaultId は legacy fallback (削除済みでも壊さない)
}
// hasPasskey → meta に credIdHash があるか
function hasPasskey() {
  const m = readMeta();
  return !!(m && m.credIdHash);
}
// getVaultAlg → v5 では常に "v5"
function getVaultAlg() { return isUnlocked() ? "v5" : null; }
// forgetPasskey → meta から credentialId / credIdHash を消すだけ
function forgetPasskey() {
  const m = readMeta() || {};
  delete m.credentialId;
  delete m.credIdHash;
  writeMeta(m);  // Phase 7.1-W: profile-aware (no longer hardcoded key)
}
// newEntryId → ランダム ID 生成 (UI 用)
function newEntryId() {
  const b = crypto.getRandomValues(new Uint8Array(9));
  return "e_" + Array.from(b).map(x => x.toString(36).padStart(2, "0")).join("");
}
// publicReadUrl → arweave 直リンク
function publicReadUrl(txid, { preferTurbo = true } = {}) {
  const base = preferTurbo ? "https://turbo-gateway.com" : "https://arweave.net";
  return `${base}/${txid}`;
}
// readClientIdentity → v5 ではメタ + publicKeyHash
function readClientIdentity() {
  const m = readMeta();
  if (!m) return null;
  return {
    publicKeyHash: m.publicKeyHash ?? null,
    version: "v5",
  };
}
// forgetClientIdentity → v5 メタを完全消去
function forgetClientIdentity() { clearMeta(); }
// getTxStatus / fetchVaultStatus は将来再実装。今は最小スタブ。
// v5 端末リスト管理 — vault.credentials (本体 c の暗号化領域内に保持) ベース。
//
// 各端末追加時 (createVault / addCredentialOnThisDevice) に
//   vault.credentials.push({ credIdHash, name, addedAt, store })   (store: 保管場所、 2026-11-17〜、 passkey-stores.js)
// で記録される (= addCredentialOnThisDevice 内で実装、Phase 5.1)。
//
// 表示・rename・削除はすべて vault.credentials の操作 → saveVault。
// 削除は「envelope の w.b[i] / w.c[i] 該当エントリを除去」も伴うため
// removeCredentialV5 ヘルパー (vault-client) を経由する。
//
// device という言葉は v4 名残。v5 では「credential」(WebAuthn credential =
// 1 端末上の 1 Passkey) が正しいが、UI 側互換のためここでは device 名を保つ。

function listAuthorizedDevices() {
  const v = currentVault();
  if (!v) return [];
  const credentials = Array.isArray(v.credentials) ? v.credentials : [];
  const myCredIdHash = currentCredIdHash();
  return credentials.map((c) => ({
    deviceId:  c.credIdHash || c.id || "—",
    credIdHash: c.credIdHash || c.id || "—",
    name:      c.name || "(no name)",
    addedAt:   c.addedAt || null,
    store:     c.store && typeof c.store === "object" ? c.store : null,
    current:   c.credIdHash === myCredIdHash,
  }));
}

async function renameAuthorizedDevice(id, newName) {
  const v = currentVault();
  if (!v) throw new Error("locked");
  const list = Array.isArray(v.credentials) ? v.credentials : (v.credentials = []);
  const ent = list.find((c) => (c.credIdHash || c.id) === id);
  if (!ent) throw new Error("device not found in vault.credentials");
  ent.name = newName;
  await writeVaultNow(v);
}

async function removeAuthorizedDevice(id) {
  const v = currentVault();
  if (!v) throw new Error("locked");
  const myCredIdHash = currentCredIdHash();
  if (id === myCredIdHash) {
    throw new Error(i18n_t("app.error.cannot_delete_current_passkey"));
  }
  // 1. vault.credentials から該当 entry を除去
  const list = Array.isArray(v.credentials) ? v.credentials : (v.credentials = []);
  const before = list.length;
  const removedRow = list.find((c) => (c.credIdHash || c.id) === id) || null;
  v.credentials = list.filter((c) => (c.credIdHash || c.id) !== id);
  if (v.credentials.length === before) {
    throw new Error("device not found in vault.credentials");
  }
  // 2. envelope の w.b / w.c から credIdHash 該当 wrap を除去
  //    → vault-client の removeCredentialFromEnvelopeUI に委譲 (新 export)
  const { removeCredentialFromEnvelopeUI } = await import("/lib/vault-client.js?v=3b341042");
  await removeCredentialFromEnvelopeUI(id);
  // 3. 本体 c も再保存 (credentials 配列を反映)
  await writeVaultNow(v);
  // 4. 2026-11-21: 外したパスキーを消すよう、 この端末のパスワードマネージャーに伝える (行に credential ID があるときだけ。
  //   同じパスワードマネージャー (同期しているもの) にあるときだけ消える)。 包みも行も外し終えたあと
  if (typeof removedRow?.credentialId === "string" && removedRow.credentialId) {
    try { return { passkeyCleanup: await signalOldPasskeysGone({ oldCredentialIds: [removedRow.credentialId] }) }; }
    catch (e) { console.warn("[device-remove] signal failed:", e?.message || e); }
  }
  return { passkeyCleanup: null };
}

function currentDeviceId() {
  return currentCredIdHash();
}

async function getTxStatus(txid) {
  // Phase 5.1 で本実装に切替。client-auth.js の getTxStatus が Turbo +
  // arweave.net を並列で問い合わせて bundling / confirmed / pending /
  // not_found / rate_limited / error を返す。
  try {
    return await getTxStatusReal(txid);
  } catch (e) {
    return { state: "error", message: e?.message ?? String(e) };
  }
}
async function fetchVaultStatus() {
  // v5 では per-account 残高は /api/balance (署名認証付き) で取得する。
  // unlock 前 (signing state なし) は header に per-account 情報を表示しない
  // ようにするため、明示的に ok:false で返す (UI の if(s.ok){...} 内に入らない)。
  if (!isUnlocked()) {
    return { ok: false };
  }
  try {
    const j = await getBalanceUI();
    // 2026-11-20: 口座の移し替えの許可証で、 移し替えを済ませた (ページを閉じたあと、 新しい組で開いたとき)
    if (takeMigrationVoucherNotice() === "done") toast(i18n_t("app.ra.voucher_done"), "ok", 8000);
    // Phase 5.3-E: 成功 → サービス健康。前回 down だった場合は復旧通知。
    if (state.serviceDown) {
      state.serviceDown = false;
      toast(i18n_t("app.toast.connected"), "ok", 5000);
      renderServiceDownBanner();
      syncReadOnlyState();
    }
    return {
      ok: true,
      // Phase 6.8: server returns estimatedWrites (Math.ceil) — UI never sees raw USD.
      credits: j.estimatedWrites ?? 0,
      // Phase 7.0w-AN: balanceUsdMicro (USD × 1e6) を直接受け取り、currency 表示に使う
      balanceUsdMicro: typeof j.balanceUsdMicro === "number" ? j.balanceUsdMicro : null,
      totalDebits: j.totalWrites ?? 0,        // 表示用 (旧フィールド名互換)
      totalCredits: j.totalWrites ?? 0,
      perWriteUsd: typeof j.perWriteUsd === "number" ? j.perWriteUsd : null,
      // Phase 7.5ZN: tier 1 baseline (vault 更新の market rate) — LP/pricing 表示と統一
      perWriteUsdBase: typeof j.perWriteUsdBase === "number" ? j.perWriteUsdBase : null,
      jpyPerUsd: typeof j.jpyPerUsd === "number" ? j.jpyPerUsd : null,
      arUsd: typeof j.arUsd === "number" ? j.arUsd : null,
      arPriceStale: !!j.arPriceStale,
      // Postpaid: 未払 (ご利用額) と与信上限、書込可否 (docs/postpaid-billing-design.md §2.3)
      owedUsdMicro: typeof j.owedUsdMicro === "number" ? j.owedUsdMicro : null,
      owedJpyApprox: typeof j.owedJpyApprox === "number" ? j.owedJpyApprox : null,
      stopLimitJpy: typeof j.stopLimitJpy === "number" ? j.stopLimitJpy : null,
      registrationPaid: !!j.registrationPaid,
      canWrite: j.canWrite !== false,
      writeBlockedReason: j.writeBlockedReason ?? null,
      trialUsageUsdMicro: typeof j.trialUsageUsdMicro === "number" ? j.trialUsageUsdMicro : null,
      trialWritesRemaining: typeof j.trialWritesRemaining === "number" ? j.trialWritesRemaining : null,
      tier: j.tier ?? null,
      corpBilling: !!j.corpBilling,   // true = 社員 (請求は admin — 支払い UI を出さない)
      corpSubscriptionActive: !!j.corpSubscriptionActive,
      corpMonthUsageUsdMicro: typeof j.corpMonthUsageUsdMicro === "number" ? j.corpMonthUsageUsdMicro : null,
      corpIncludedJpy: typeof j.corpIncludedJpy === "number" ? j.corpIncludedJpy : null,
      latestTxId: j.latestTxId ?? null,
      latestTxAt: j.latestTxAt ?? null,
      migratedTo: j.migratedTo ?? null,
      frozen: !!j.frozen,
      frozenReason: j.frozenReason ?? null,
    };
  } catch (e) {
    console.warn("getBalanceUI failed:", e?.message ?? e);
    {
      const vn = takeMigrationVoucherNotice();
      if (vn && vn.failed) toast(i18n_t("app.ra.voucher_failed", { reason: String(vn.failed) }), "err", 15000);
    }
    // Phase 5.3-E: 失敗パターンを分類:
    //   - network error / 5xx → サービス側問題、serviceDown フラグを立てる
    //   - 401/403 → 認証問題 (別件)、フラグは立てない
    const msg = String(e?.message ?? "");
    const looksLikeServiceDown =
      msg.includes("Failed to fetch") ||
      msg.includes("NetworkError") ||
      /\b5\d\d\b/.test(msg);  // 500-599
    if (looksLikeServiceDown && !state.serviceDown) {
      state.serviceDown = true;
      renderServiceDownBanner();
      syncReadOnlyState();
    }
    return { ok: false, error: msg };
  }
}

/**
 * Phase 5.3-E: サービスダウン時に vault view 上部に banner を出す。
 * 「読み出しは可、保存は復旧後」を明示。冪等。
 */
function renderServiceDownBanner() {
  const host = document.getElementById("service-down-banner");
  if (!host) return;
  if (!state.serviceDown) { host.innerHTML = ""; return; }
  host.innerHTML = `
    <div style="background: #FEF3C7; border-left: 4px solid #F59E0B; padding: 12px 16px; border-radius: 6px; margin-bottom: 12px; font-size: 14px; line-height: 1.6;">
      ${i18n_t("app.banner.service_down_html")}
    </div>
  `;
}

/**
 * Phase 7.x: Vault が hard cap (VAULT_SIZE_BLOCK_BYTES) の 80% 以上に達したら
 * vault view 上部に常設の警告 banner を出す。閾値を下回れば自動で消える。冪等。
 * save 時の transient toast (VAULT_SIZE_WARN_BYTES) とは別系統で、こちらは
 * 「これ以上ためると保存できなくなる」緊急度の高い恒常警告。
 */
function renderVaultCapacityBanner() {
  const host = document.getElementById("vault-capacity-banner");
  if (!host) return;
  let bytes = 0;
  try {
    if (state.vault) {
      bytes = new TextEncoder().encode(JSON.stringify(state.vault)).length;
    }
  } catch { bytes = 0; }
  if (bytes < VAULT_SIZE_BANNER_BYTES) {
    host.innerHTML = "";
    host.classList.add("hidden");
    return;
  }
  const pct = Math.min(100, Math.round((bytes / VAULT_SIZE_BLOCK_BYTES) * 100));
  host.innerHTML = i18n_t("app.banner.capacity_nearly_full_html", { pct });
  host.classList.remove("hidden");
}
import {
  generateQrSvg,
  generateDeviceAddQrSvg,
  generateOtpauthQrSvg,
  generateMasterQrSvg,
  scanQrFromCamera,
  scanQrFromImage,
  drawQrOnCanvas,
  drawMasterQrOnCanvas,
  hasNativeBarcodeDetector,
} from "/lib/qr.js?v=0a65c9a6";
// 2026-11-17: 登録されている端末の一覧に、 パスキーの保管場所を出す
import { describePasskeyStore, passkeyProviderName, registrationEnv } from "/lib/passkey-stores.js?v=41371abe";
import { unlockStepModel, haveRoute, nextStepFor, deviceKey, isPhoneEnv, quickUnlockNotice } from "/lib/unlock-have.js?v=b70083db";   // 2026-11-22: 解錠の画面の決まり
import { passkeyFollowupGuide, passkeyFollowupFailedText, passkeyCleanupText, passkeyCleanupSent, passkeyOthersText } from "/lib/passkey-followup-ui.js?v=519d40b5";


// Phase 5.3-J: Passkey 識別用のデフォルト表示名を組み立てる。
// picker やデバイス一覧で「どの端末の何の Passkey か」が分かるように、
// 「ブラウザ + プラットフォーム + 月日時刻」を含める。
function _defaultPasskeyDisplayName() {
  const ua = navigator.userAgent || "";
  let browser = "Browser";
  if (/Chrome\/\d/.test(ua) && !/Edg\/|OPR\//.test(ua)) browser = "Chrome";
  else if (/Edg\//.test(ua)) browser = "Edge";
  else if (/Firefox\//.test(ua)) browser = "Firefox";
  else if (/Safari\//.test(ua) && !/Chrome\//.test(ua)) browser = "Safari";
  else if (/OPR\//.test(ua)) browser = "Opera";
  // Platform をざっくり (navigator.platform は deprecated 気味だが残ってる)
  const plat = navigator.platform || "Unknown";
  let os = "Device";
  if (/Mac/i.test(plat)) os = "Mac";
  else if (/Win/i.test(plat)) os = "Windows";
  else if (/iPhone/i.test(plat)) os = "iPhone";
  else if (/iPad/i.test(plat)) os = "iPad";
  else if (/Android/i.test(navigator.userAgent || "")) os = "Android";
  else if (/Linux/i.test(plat)) os = "Linux";
  const d = new Date();
  const mm = String(d.getMonth() + 1).padStart(2, "0");
  const dd = String(d.getDate()).padStart(2, "0");
  const hh = String(d.getHours()).padStart(2, "0");
  const mn = String(d.getMinutes()).padStart(2, "0");
  return `${browser} on ${os} (${mm}/${dd} ${hh}:${mn})`;
}

// =====================================================================
// App state
// =====================================================================
const state = {
  password: null,          // kept in memory while unlocked
  vault: null,             // decrypted vault object
  latestTxId: null,
  filter: "",
  editingId: null,         // null = new entry, string = editing existing
  saving: false,
  bundlerReadBase: null,   // self-hosted bundler's public read URL, from /api/status
  credits: null,           // last known estimatedWrites (Math.ceil(balance / per-write)). Phase 6.8: not raw USD.
  balanceUsdMicro: null,   // Phase 7.0w-AN: last known USD balance × 1e6 (currency 表示用)
  owedUsdMicro: null,      // Postpaid: 未払 (= ご利用額) USD × 1e6
  trialUsageUsdMicro: null,// Postpaid: お試し中の参考額 (請求されない、登録で owed=0 スタート)
  owedJpyApprox: null,     // Postpaid: 未払の JPY 概算 (サーバ計算)
  stopLimitJpy: null,      // Postpaid: 書込停止となる未払上限 (JPY)
  registrationPaid: false, // Postpaid: 登録料支払い済みか
  canWrite: true,          // Postpaid: サーバ判定の書込可否
  writeBlockedReason: null,// Postpaid: 不可理由 (registration_required | insufficient_credits | frozen)
  perWriteUsd: null,       // last known "consume USD per write" (本日のコスト ¥X/回 表示元)
  jpyPerUsd: null,         // 2026-10-27: 請求と同じ円換算レート (サーバの jpyPerUsd)。null なら _jpyPerUsd() の既定値
  arUsd: null,             // last known AR/USD spot (display 用、debug)
  readOnly: false,         // true when the active vault is migrated/frozen — saves & deletes are blocked
  // Phase 5.3-E: 課金サーバ (Cloudflare Worker + KV) の健康度。/api/balance や
  // /api/write が 5xx / network エラーで連続失敗すると true になり、UI が
  // 「読み出し専用モード」表示に切り替わる。次回 /api/* が 200 で復旧したら
  // false に戻る。読み出し自体はサーバ非依存なので vault 表示は影響なし。
  serviceDown: false,
};

// 2026-11 書き込みの確認: state.vault に入るのは、読み込んだ直後か書き込み済みの vault。
//   その中身を save-debounce に覚えさせ、「変更を取り消す」で戻れるようにする。
{
  let _vault = state.vault;
  Object.defineProperty(state, "vault", {
    get() { return _vault; },
    set(v) { _vault = v; markVaultClean(v); },
    enumerable: true,
  });
}

// Phase 6.7: Vault プレーン JSON サイズの soft / hard 上限。
// PAD_BUCKETS = [80, 160, 240] KiB に整合。
//   60 KB 超 → 警告 toast (80 KiB バケットの上限が近い、次の保存で高コスト tier へ
//              promote される可能性。1 回あたりのコストが上がる)
//   230 KB 超 → 保存ブロック (240 KiB バケット最終キャパ、
//               これを超えると padPlaintext が throw して confusing なエラーが出る)
const VAULT_SIZE_WARN_BYTES  =  60 * 1024;
const VAULT_SIZE_BLOCK_BYTES = 230 * 1024;

// Phase 7.x: 永続 capacity banner の閾値。hard cap (230 KiB) の 80% に達したら
// vault view 上部に「ドライブがほぼ満杯」の常設バナーを表示する。これは save 時の
// 60 KiB transient toast とは別で、より緊急度が高い (これ以上ためると保存不可)。
const VAULT_SIZE_BANNER_BYTES = Math.round(VAULT_SIZE_BLOCK_BYTES * 0.8);

// Phase 6.8.10: 表示用「実用上限 = PAD_BUCKETS[0] = 80 KiB」。これを超えると
// 次のコスト tier (~2x, ~3x) に promote されるため、ユーザの実 actionable 閾値は
// VAULT_SIZE_BLOCK_BYTES (230 KiB hard cap) ではなく 80 KiB (cheapest tier 上限)。
// 230 KiB は server reject の最後の壁として残し、UI には見せない。
const VAULT_BUCKET_SOFT_BYTES = 80 * 1024;
const VAULT_BUCKET_TIER2_BYTES = 160 * 1024;

// Threshold below which we display a "low balance" warning in the header
// and surface a i18n_t("app.button.buy_credits_plus") CTA. Tuned to give the user a chance to
// top up before they actually hit a 402 on save.
const LOW_CREDIT_WARN = 5;

// =====================================================================
// View switching
// =====================================================================
const views = {
  picker: document.getElementById("view-profile-picker"),  // Phase 7.1-W
  create: document.getElementById("view-create"),
  "create-hwkey": document.getElementById("view-create-hwkey"),  // envelope v7 増分2
  unlock: document.getElementById("view-unlock"),
  vault: document.getElementById("view-vault"),
  recoveryShow: document.getElementById("view-recovery-show"),
  restore: document.getElementById("view-restore"),
  deviceAddRedeem: document.getElementById("view-device-add-redeem"),  // Phase 7.1-AG
};
// ダイスの言葉の部品 (showView から使うので、ここで先に宣言する)
const _dice = { create: null, secPw: null, inputs: {} };
// Phase 7.0w-U: パスワード入力欄に表示/非表示トグル (👁) を全自動付加。
// 全 <input type="password"> を <div.pw-wrap> に内包し、右端に目アイコンを置く。
// ロック解除・初期登録・Recovery 入力等、全 password 入力が対象。
// 既に attach 済の input は重複処理しない (data-pw-toggle-attached マーカー)。
const _EYE_OPEN_SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3-7 10-7 10 7 10 7-3 7-10 7-10-7-10-7z"/><circle cx="12" cy="12" r="3"/></svg>';
const _EYE_CLOSED_SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-10-7-10-7a18.45 18.45 0 0 1 3.21-4.79"/><path d="M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 10 7 10 7a18.5 18.5 0 0 1-2.16 3.19"/><path d="m1 1 22 22"/></svg>';

function attachPasswordToggles(root = document) {
  const inputs = root.querySelectorAll('input[type="password"]:not([data-pw-toggle-attached])');
  inputs.forEach((input) => {
    input.setAttribute("data-pw-toggle-attached", "1");

    // input が既に .pw-wrap に内包されていなければラップする
    let wrap = input.parentElement;
    if (!wrap || !wrap.classList.contains("pw-wrap")) {
      wrap = document.createElement("div");
      wrap.className = "pw-wrap";
      // Phase 7.0w-X: inline style で確実に適用 (CSS specificity 問題回避)
      wrap.style.cssText = "position:relative; display:block; width:100%;";
      input.parentNode.insertBefore(wrap, input);
      wrap.appendChild(input);
    }

    // Phase 7.0w-X: input の右 padding を inline style で強制 (auth-card の :not() に負けないため)
    input.style.paddingRight = "48px";

    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "pw-toggle";
    btn.tabIndex = -1;  // tab 移動を阻害しない
    btn.setAttribute("aria-label", i18n_t("app.password.toggle_show"));
    btn.innerHTML = _EYE_CLOSED_SVG;
    // Phase 7.0w-X: inline style で確実に表示 (Android Chrome で CSS が効かない事象への対応)
    btn.style.cssText =
      "position:absolute; right:6px; top:50%; transform:translateY(-50%); " +
      "z-index:10; background:transparent; border:none; cursor:pointer; " +
      "padding:6px; color:#475569; border-radius:4px; " +
      "width:36px; height:36px; line-height:0; " +
      "display:inline-flex; align-items:center; justify-content:center;";

    btn.addEventListener("click", (e) => {
      e.preventDefault();
      e.stopPropagation();
      const isHidden = input.type === "password";
      input.type = isHidden ? "text" : "password";
      btn.innerHTML = isHidden ? _EYE_OPEN_SVG : _EYE_CLOSED_SVG;
      btn.setAttribute(
        "aria-label",
        isHidden ? i18n_t("app.password.toggle_hide") : i18n_t("app.password.toggle_show")
      );
    });

    wrap.appendChild(btn);
  });
}

function showView(name) {
  const _wasUnlock = !!views.unlock && !views.unlock.classList.contains("hidden");
  for (const [n, el] of Object.entries(views)) el.classList.toggle("hidden", n !== name);
  // 2026-11-22: 解錠の画面を新しく出すときは、 ふだんの段階から (手元にあるものの選択も消す)
  if (name === "unlock" && !_wasUnlock) { try { _unlockReset(); } catch (_) {} }
  // 画面を離れるので、 印刷用の紙 (Recovery キット・マスターのメモ) を消す (時計では消さない。 _clearPrintPages)
  _clearPrintPages();
  // Phase 7.0w-U: view 切替のたびに新規 password input にトグル付加
  attachPasswordToggles();
  // 2026-11-08: ダイスの言葉の部品は、その画面を初めて出すときに付ける (単語表を先に読まない)
  try { _mountDiceWordsFor(name); } catch (e) { console.warn("[dicewords] mount:", e?.message ?? e); }
  // Phase ZZ-LOCK: グローバルロックボタン — vault view のみ visible
  try { document.getElementById("lock-btn-global")?.classList.toggle("hidden", name !== "vault"); } catch {}
  // 素早い解錠: 解錠画面の一番上に「マスターなしで開く」を出す (この端末に使える登録があるとき)
  if (name === "unlock") { try { _quRenderUnlockButton(); } catch (e) { console.warn("[quick-unlock] button:", e?.message); } }
  if (name === "unlock") { try { _applyUnlockPkRsFlag(); } catch (_) {} }   // 2026-11-21: 知らせの「Recovery とパスキーで開く」から来た
  if (name === "unlock") { try { _renderUnlockStep(); } catch (e) { console.warn("[unlock] step:", e?.message); } }
  if (name === "vault") {
    // pricing.html から #purchase=<pack> で来ていた場合、unlock 完了で
    // vault 画面遷移したタイミングで即 Stripe Checkout に redirect させる。
    tryConsumePendingPurchase?.();
    // Phase 7.1-C: mode に応じて UI 要素を show / hide する (= async、 fire-and-forget)
    applyVaultModeUI().catch(e => console.warn("[mode-ui] error:", e?.message ?? e));
    // Phase 7.5ZZ / 2026-11-08: Android TWA の自動入力 初期設定カード。直前の解錠で provision URL が
    //   用意できているとき(= TWA)だけ表示する。「📲 自動入力に登録」はタップ(=user gesture)で
    //   credId+uh を native へ渡す (custom scheme 起動には activation が必須)。
    try { _androidAutofillSetup.render(); } catch (e) { console.warn("[android-autofill] setup card:", e?.message); }
    // 2026-11-20: Recovery の漏れの知らせ (GitHub Secret Scanning)。 解錠のあと 1 回だけ取りに行く (失敗しても止めない)
    _maybeShowRecoveryLeakNotice();
    // 2026-11-21: 解錠で別のドライブの記録に切り替えたら、 一言知らせる
    try {
      const sw = takeProfileSwitchNotice();
      if (sw) {
        const key = sw.via === "passkey" ? "app.profile.switched_by_passkey"
          : sw.via === "hwkey" ? (sw.created ? "app.profile.switched_hwkey_new" : "app.profile.switched_hwkey_existing")
          : (sw.created ? "app.profile.switched_new" : "app.profile.switched_existing");
        toast(i18n_t(key), "info", 12000);
      }
    } catch (e) { console.warn("[profile] switch notice:", e?.message); }
  }
  // Phase 6.8.40: Turnstile は signup view (create) 表示時のみ lazy load。
  // unlock 中など他 view では Turnstile 関連の inline script / PAT challenge /
  // challenges.cloudflare.com の network 通信を一切起こさない。
  // Phase 6.8.40 / 6.8.42: signup view 表示時のみ Turnstile widget を起動。
  // 他 view に遷移する時は widget を完全破棄 → iframe / worker / PAT challenge 停止。
  if (name === "create" || name === "create-hwkey") {
    _initTurnstileSiteKey?.();
  } else {
    _destroyTurnstile?.();
  }
}

// =====================================================================
// Phase 7.1-G: Business mode signup helper — corp/join + Recovery deposit
// =====================================================================
//
// 招待コード経由で createVault した直後に呼ぶ:
//   1. corpJoinUI(code) — server に「この公開鍵を companyId に bind」
//   2. corpInfoUI() — admin の公開鍵 (b64u 65-byte uncompressed P-256) を取得
//   3. eciesEncrypt(adminPubKey, Recovery 文字列) → ciphertext payload
//   4. corpRelaySendUI({ to: adminPkHash, kind: 'recovery-deposit', payload })
//
// 失敗時 (admin 公開鍵がまだ server に届いてない等) は throw、caller が toast 表示。
async function _businessJoinAndDeposit(inviteCode, recoverySecret) {
  // Phase 7.2-B (α): Recovery deposit (admin への relay) を廃止。
  //   corp/join のみ実行 (= server に「この公開鍵を slot に bind」)。
  //   Recovery は社員自身が encryptedRecovery として自分の vault に保管 (= Personal mode 同様)。
  const joinRes = await corpJoinUI(inviteCode);
  console.log("[business-mode] joined corp:", joinRes);

  // audit push のため info を先に取得しておく
  let infoRes;
  try { infoRes = await corpInfoUI(); } catch (e) { /* non-fatal */ }
  if (infoRes) state._corpInfo = infoRes;

  // audit: 社員 signup event を admin に通知 (= ECIES で admin に届く、 admin 側で複合)
  _auditPushEvent({ action: "employee-signed-up",
    details: { companyId: infoRes?.member?.companyId, slotId: joinRes?.slotId,
               displayName: _defaultPasskeyDisplayName() || "新社員" } }).catch(() => {});

  // Phase 7.2-B (α): Recovery purge は不要 (= 社員自身が自分の vault に encryptedRecovery として保管、
  //   admin に転送する経路自体が無くなった)。 後続の addCredentialOnThisDevice 等で session.recoveryMaterial が必要。
}

// =====================================================================
// Phase 7.1-C: Vault mode UI switch
// =====================================================================
//
// mode === "personal" → 既存通り (Recovery 表示メニュー / 購入 UI 表示)
// mode === "business" → Recovery 表示メニュー hide、購入 UI hide (admin が管理)
// mode === "admin"   → Recovery 表示メニュー 表示 (= admin 自身の Recovery)、
//                      tab-admin show、購入 UI 表示 (= admin が会社の支払担当)
async function applyVaultModeUI() {
  let mode = currentVaultMode();
  let inBusiness = mode === "business";
  let inAdmin    = mode === "admin";
  const inHwkey  = mode === "hwkey";   // envelope v7 増分2: YubiKey 専用 vault

  // Phase 7.1-W: 現 profile の kind / companyId を vault.mode に合わせて relabel
  //   (= "default" として migrate された profile が会社 vault なら kind="admin"/"corp" に更新)
  try {
    const profMod = await import("/lib/profiles.js?v=3b8088da");
    const activeId = profMod.getActiveProfileId();
    if (activeId) {
      const v = currentVault();
      if (v?.mode) {
        const kind = v.mode === "admin" ? "admin" : v.mode === "business" ? "corp" : "personal";
        profMod.updateProfile(activeId, { kind, companyId: v.companyId || undefined });
      }
    }
  } catch (e) { /* non-fatal */ }

  // Phase 7.1-G.4: server-side corp membership も判定 (vault.mode が legacy で
  // "personal" のまま corp join した user を救済)。一度 cache する。
  if (!inBusiness && !inAdmin && !inHwkey && !state._corpInfoChecked) {
    state._corpInfoChecked = true;
    try {
      const info = await corpInfoUI();
      state._corpInfo = info;
      if (info?.member) {
        const isServerAdmin = !!info.member.isAdmin;
        if (isServerAdmin) {
          // server 側 admin → admin mode 扱い + vault に mode='admin' を self-heal
          mode = "admin"; inAdmin = true;
          const v = currentVault();
          let healed = false;
          if (v && v.mode !== "admin") { v.mode = "admin"; healed = true; }
          if (v && v.companyId !== info.member.companyId) {
            v.companyId = info.member.companyId; healed = true;
          }
          // Phase 7.1-P: employees / policy / additionalAdmins 配列を必ず初期化
          //   self-heal 経路で undefined のままだと _processRecoveryDeposits や
          //   admin 一覧 render が正しく動かない
          if (v && !Array.isArray(v.employees)) { v.employees = []; healed = true; }
          if (v && !Array.isArray(v.additionalAdmins)) { v.additionalAdmins = []; healed = true; }
          if (v && !v.policy) {
            v.policy = { allowEmployeePasswordChange: false, requireRotateOnEmployeeLeave: true };
            healed = true;
          }
          if (healed) scheduleSave(v);
        } else {
          // server 側 employee → business mode 扱い + vault に mode='business' を self-heal
          mode = "business"; inBusiness = true;
          const v = currentVault();
          if (v && v.mode !== "business") {
            v.mode = "business";
            v.companyId = info.member.companyId;
            scheduleSave(v);
          }
        }
      }
    } catch (e) {
      console.warn("[mode-ui] corp/info check failed (non-fatal):", e?.message ?? e);
    }
  }

  // Tab-admin: admin mode のみ表示
  const tabAdmin = document.getElementById("tab-admin");
  if (tabAdmin) tabAdmin.classList.toggle("hidden", !inAdmin);

  // Phase 7.2-B (α): business mode でも社員自身が Recovery / Master を管理するので
  //   従来 hide していた menu を表示する (= Personal mode 同様)。
  // envelope v7 増分2: hwkey (YubiKey 専用) は Master も Recovery も持たないため、
  //   ローテーション系 / 端末一覧セクションをすべて隠す。
  //   (YubiKey の追加は sec-hwkey-devices セクションで対応。削除 UI は今後の増分。)
  for (const id of ["sec-show-recovery", "sec-pw", "sec-master-paper", "sec-pk", "sec-incident", "sec-devices"]) {
    const el = document.getElementById(id);
    if (el) el.classList.toggle("hidden", inHwkey);
  }
  // hwkey 専用: 登録済み YubiKey セクションは hwkey モードでのみ表示。
  const hwkeyDevSec = document.getElementById("sec-hwkey-devices");
  if (hwkeyDevSec) hwkeyDevSec.classList.toggle("hidden", !inHwkey);
  // 設定モーダルの intro 文言を mode に合わせて差し替える。
  const settingsIntro = document.getElementById("settings-intro");
  if (settingsIntro) {
    const introKey = inHwkey ? "app.settings.intro_hwkey" : "app.settings.intro";
    settingsIntro.setAttribute("data-i18n", introKey);
    settingsIntro.textContent = i18n_t(introKey);
  }

  // 購入 UI: business mode で hide (会社が支払う、社員は購入不要)
  const buyBtns = document.querySelectorAll(
    ".purchase-pack-btn, #purchase-pack-btn, #pricing-link, .pricing-link"
  );
  buyBtns.forEach(b => b.classList.toggle("hidden", inBusiness));

  // Hint banner for business mode
  let banner = document.getElementById("business-mode-banner");
  if (inBusiness && !banner) {
    banner = document.createElement("div");
    banner.id = "business-mode-banner";
    banner.style.cssText = "background:#EFF6FF; border-left:3px solid #0EA5E9; padding:8px 12px; margin-bottom:12px; font-size:12px; color:#0C4A6E; border-radius:4px;";
    banner.innerHTML = `🏢 <strong>${i18n_t("app.business.mode_label") || "会社モード"}</strong>: ${i18n_t("app.business.banner_hint_alpha") || "会社ネットワーク内でのみ使えます。 Recovery は自分で安全に保管してください。"}`;
    const vaultView = document.getElementById("view-vault");
    if (vaultView) vaultView.insertBefore(banner, vaultView.firstChild);
  } else if (!inBusiness && banner) {
    banner.remove();
  }

  // Phase 7.x #427: admin 解錠時に K1 自動配布を fire (= 30s throttle 共有)
  //   旧: admin が「管理」 tab を開いた瞬間にだけ走る (= renderAdminConsole の setTimeout)
  //   新: admin が vault を解錠した時点で fire — social 通知 (Slack/メール等) で
  //       社員 signup を知った admin は arpass を解錠するだけで K1 配布完了。
  //   #426 (k1Pending write block) との combo で、 社員側の待ち時間最小化。
  if (inAdmin) {
    // #428: badge を初期表示 (非同期、 unlock 直後の他処理と並行)
    _updateAdminTabBadge().catch(() => {});
    setTimeout(async () => {
      try {
        if (Date.now() - _lastAutoK1DistributeAt < 30_000) return;
        const status = currentAdminK1Status();
        if (!status?.hasK1) return;  // admin K1 未生成は対象外 (admin が手動で生成すべき)
        const _offboarded = _offboardedPkSet();
        const pending = (await listPendingEmployees())
          .filter((m) => !_offboarded.has(m.pkHash));
        if (!pending || pending.length === 0) return;
        _lastAutoK1DistributeAt = Date.now();
        console.log(`[admin-unlock-auto-k1] ${pending.length} 名の K1 未配布社員を自動配布 (unlock trigger)`);
        const results = await distributeK1ToAllPendingSafe(_offboarded);
        const okCount = results.filter(r => r.ok).length;
        const failCount = results.length - okCount;
        if (okCount > 0) {
          try { toast(`🎉 新規社員 ${okCount} 名に K1 を自動配布しました` + (failCount > 0 ? ` (${failCount} 名失敗)` : ""), "ok", 10000); } catch {}
          // 配布完了で badge も refresh (= count 0 で消える想定)
          _updateAdminTabBadge().catch(() => {});
        } else if (failCount > 0) {
          console.warn("[admin-unlock-auto-k1] 全配布失敗:", results);
        }
      } catch (e) {
        const msg = String(e?.message || "");
        if (msg.includes("429") || msg.toLowerCase().includes("rate")) {
          console.log("[admin-unlock-auto-k1] rate-limited; retry on admin tab open");
        } else {
          console.warn("[admin-unlock-auto-k1] failed (non-fatal):", msg);
        }
      }
    }, 3000);  // 3 秒待ち = unlock 直後の他処理 (= corp/info, balance fetch 等) が落ち着いた頃
  }
}

// =====================================================================
// Toast
// =====================================================================
function toast(msg, type = "", durationMs = 3500) {
  const el = document.createElement("div");
  el.className = "toast " + type;
  el.textContent = msg;
  document.getElementById("toasts").appendChild(el);
  setTimeout(() => el.remove(), durationMs);
}

// =====================================================================
// Phase 6.7: Save status badge — debounce 中の保存状態を header に表示
// =====================================================================
// 2026-07-12: 保存先ストレージ (Turbo/Arweave) の一時障害を判定。
//   server 由来: upload_failed(502)/storage 系 503/プラットフォーム 502 (HTML page)。
//   client 由来: Load failed / Failed to fetch (= 応答なしで接続断)。
//   これらは全て「まだ保存されていない・後で再試行すれば直る」性質なので、
//   生のエラー文字列ではなく専用の分かりやすいメッセージで案内する。
function _isStorageOutageError(err) {
  if (!err) return false;
  if (err.code === "upload_failed" || err.code === "storage_outage" ||
      err.code === "private_pool_unavailable" || err.code === "free_pool_unavailable") return true;
  const s = err.status;
  if (s === 502 || s === 503 || s === 504) return true;
  return /HTTP 50[234]|Bad gateway|Load failed|Failed to fetch|NetworkError/i.test(String(err.message || ""));
}

function updateSaveStatusBadge(saveState, info = {}) {
  let el = document.getElementById("save-status-badge");
  if (!el) {
    // Phase 7.4: header 3 行レイアウト化により #header-meta は廃止。
    //   保存 badge は行2 wrapper (#header-status-row) に append。 #header-account
    //   (= TX 状態) の sibling になるので refreshHeader の innerHTML 書換えで
    //   消えない。 CSS (margin-left:auto) で行2 右端に寄せる。
    const target = document.getElementById("header-status-row")
                || document.querySelector("header.top")
                || document.querySelector("header");
    if (!target) return;
    el = document.createElement("span");
    el.id = "save-status-badge";
    el.style.cssText = "margin-left:8px;font-size:11px;padding:2px 8px;border-radius:8px;color:#fff;display:inline-block;vertical-align:middle;transition:background 0.2s,opacity 0.3s;";
    // Phase 6.7-7: dirty / error 時に badge クリックで書き込みの確認 / 再試行を出す。
    // 2026-11: すぐには書き込まず、確認画面で中身を見せてから書く。
    // CSP 上 inline onclick は不可だが element.onclick = func は OK (function reference)。
    el.addEventListener("click", () => {
      const status = getSaveStatus();
      if (status.state === "dirty") {
        confirmPendingWrite().catch(() => {});
      } else if (status.state === "error") {
        // Phase 6.8.25: 残高不足エラーの場合は purchase modal を開く (re-try してもまた 402)
        const err = status.error;
        if (err?.code === "insufficient_credits" || err?.status === 402) {
          if (typeof window.openPurchasePackModal === "function") {
            window.openPurchasePackModal();
          }
        } else {
          confirmPendingWrite().catch(() => {});
        }
      }
    });
    target.appendChild(el);
  }
  // Phase ZZ-SAVE: dirty / saving 時は TX badge (#header-account) を隠して
  // save badge が同位置 (= 行 2 / desktop は inline) を占有する。 これで
  // 「未保存 — クリックで今すぐ保存」 が wrap せず 1 line に収まる。
  const txEl = document.getElementById("header-account");
  const _hideTx = () => { if (txEl) txEl.style.display = "none"; };
  const _showTx = () => { if (txEl) txEl.style.display = ""; };
  switch (saveState) {
    case "dirty": {
      // Phase 6.7-7 / 2026-11: まだ書き込んでいないこと、クリックで確認して書けることを明示。
      el.textContent = i18n_t("app.save_status.dirty");
      el.style.background = "#F59E0B";
      el.style.cursor = "pointer";
      el.style.opacity = "1";
      el.title = i18n_t("app.save_status.dirty_tooltip");
      // 書き込み待ちを残して 1 操作だけ書いたとき (writeOnly) は、書いた版の txid が来る
      if (info?.txid) state.latestTxId = info.txid;
      _hideTx();
      break;
    }
    case "saving":
      el.textContent = i18n_t("app.save_status.saving");
      el.style.background = "#0EA5E9";
      el.style.cursor = "default";
      el.style.opacity = "1";
      el.title = i18n_t("app.save_status.saving_tooltip");
      _hideTx();
      break;
    case "saved": {
      // Phase 6.8: info?.credits is the new estimatedWrites (Math.ceil) returned
      // from /api/write — server-side account is sanitized so UI sees write counts only.
      const credits = info?.credits;
      el.textContent = (typeof credits === "number")
        ? i18n_t("app.save_status.saved_with_credits", { credits })
        : i18n_t("app.save_status.saved");
      el.style.background = "#10B981";
      el.style.cursor = "default";
      el.style.opacity = "1";
      el.title = i18n_t("app.save_status.saved_tooltip");
      // Sync state.credits + latestTxId from this real save
      if (typeof credits === "number") state.credits = credits;
      if (info?.txid) state.latestTxId = info.txid;
      try { maybeShowRateNudge(); } catch (_) {}   // 2026-07-13: 評価ナッジ (リンク版)
      // Phase ZZ-SAVE-2: saved 中も TX hide 継続 (= layout 競合防止)。
      _hideTx();
      // Auto-fade after 4 seconds when idle
      setTimeout(() => {
        if (el && el.textContent.startsWith("✓")) {
          el.style.opacity = "0";
          // fade transition 完了 (= 0.3s) 後に badge を DOM から完全削除し TX を復帰。
          // display:none ではなく remove() を使う理由: mobile CSS の
          // '#save-status-badge:not(:empty) { display:inline-flex !important }' が
          // inline display:none を上書きしてしまうため。 next dirty/saving で再生成。
          setTimeout(() => {
            if (el && el.style.opacity === "0") {
              el.remove();
              _showTx();
            }
          }, 350);
        }
      }, 4000);
      // Refresh header (credits display) — TX は hidden だが innerHTML は更新
      if (typeof refreshHeader === "function") refreshHeader().catch(() => {});
      // Phase 7.x: 保存完了でサイズが変わるので capacity banner を再評価。
      renderVaultCapacityBanner();
      break;
    }
    case "error": {
      // Phase 6.8.25: 402 insufficient_credits を専用表示にする
      const err = info?.error;
      const isOutOfBalance = err?.code === "insufficient_credits" || err?.status === 402;
      if (isOutOfBalance) {
        el.textContent = i18n_t("app.save_status.error_balance");
        el.title = i18n_t("app.save_status.error_balance_tooltip");
      } else if (_isStorageOutageError(err)) {
        el.textContent = i18n_t("app.save_status.error_outage");
        el.title = i18n_t("app.save_status.error_outage_tooltip");
      } else {
        el.textContent = i18n_t("app.save_status.error");
        el.title = i18n_t("app.save_status.error_tooltip");
      }
      _showTx();  // Phase ZZ-SAVE: error 時は TX も表示で context 提供
      el.style.background = "#DC2626";
      el.style.cursor = "pointer";
      el.style.opacity = "1";
      break;
    }
    case "conflict": {
      // Phase 7.1-O: 楽観ロック 409 — UI modal で解決させる
      el.textContent = i18n_t("app.save_status.conflict") || "⚠ 競合";
      el.title = i18n_t("app.save_status.conflict_tooltip") || "サーバの内容と差分あり (クリックで解決)";
      el.style.background = "#F59E0B";
      el.style.cursor = "pointer";
      el.style.opacity = "1";
      _openVersionConflictModal();  // 自動表示
      break;
    }
    case "idle":
    default:
      el.style.opacity = "0";
      break;
  }
}

// =====================================================================
// 書き込みの確認 (2026-11)
// Arweave への書き込みは消せず、1 回ごとにご利用として数えるので、書き込む前に
// 必ず中身を見せて本人に決めてもらう。save-debounce は自分では書き込まず、
// 5 分たつと onConfirmNeeded でここを呼ぶ。自動ロック (10 分無操作) だけは、
// 保存したつもりのパスワードを失わないよう書き込んでからロックする (八巻さん判断)。
//   "pending": 5 分後・バッジ → 書き込む / あとで / 変更を取り消す
//   "lock":    ロックボタン → 書き込んでロック / 書き込まずにロック / 戻る
//   "file":    ファイル追加 → 書き込む / やめる (本体と一覧を続けて書き込む)
//   "direct":  設定のその場書き込み (端末名など) → 書き込む / やめる
// 答えは "write" | "later" | "discard" | "cancel"。
// =====================================================================
function initSaveFlow() {
  initSaveDebounce({
    saveVault,
    onStatus: (s, info) => updateSaveStatusBadge(s, info),
    onConfirmNeeded: () => { confirmPendingWrite().catch(() => {}); },
    beforeUnloadMessage: i18n_t("app.confirm.beforeunload_unsaved"),
  });
}

const WRITE_CONFIRM_BUTTONS = {
  pending: { write: "app.write_confirm.btn_write", later: "app.write_confirm.btn_later", discard: "app.write_confirm.btn_discard" },
  lock:    { write: "app.write_confirm.btn_write_lock", cancel: "app.write_confirm.btn_back", discard: "app.write_confirm.btn_lock_nowrite" },
  file:    { write: "app.write_confirm.btn_write", cancel: "app.write_confirm.btn_cancel" },
  direct:  { write: "app.write_confirm.btn_write", cancel: "app.write_confirm.btn_cancel" },
};
let _wcMode = null;
let _wcResolve = null;

function _hasPendingWrite() {
  const st = getSaveStatus().state;
  return st === "dirty" || st === "error";
}

// 最後に書き込んだ (読み込んだ) 中身と比べて、書き込み待ちの変更を数える。
function _pendingChangeSummary() {
  const cur = state.vault;
  const cleanJson = getCleanVaultJson();
  if (!cur || !cleanJson) return null;
  const old = JSON.parse(cleanJson);
  const shown = (list) => (Array.isArray(list) ? list : []).filter((e) => !e.hidden);
  const before = new Map(shown(old.entries).map((e) => [e.id, JSON.stringify(e)]));
  let added = 0, changed = 0;
  for (const e of shown(cur.entries)) {
    const prev = before.get(e.id);
    if (prev === undefined) added++;
    else if (prev !== JSON.stringify(e)) changed++;
    before.delete(e.id);
  }
  // パスワードとファイルの一覧のほか (設定用の hidden エントリなど) はまとめて「そのほか」。
  // updatedAt は編集のたびに変わるだけなので数えない
  const rest = (v) => JSON.stringify({ ...v, entries: (v.entries || []).filter((e) => e.hidden), records: null, updatedAt: null });
  return {
    added, changed, removed: before.size,
    files: JSON.stringify(old.records ?? null) !== JSON.stringify(cur.records ?? null),
    other: rest(old) !== rest(cur),
  };
}

function _renderWriteConfirm(mode, opts) {
  const lines = [];
  if (mode === "file") lines.push(i18n_t("app.write_confirm.file_line", { name: opts.fileName || "" }));
  if (mode === "direct" && opts.what) lines.push(opts.what);
  if (_hasPendingWrite()) {
    const s = _pendingChangeSummary();
    const pend = [];
    if (s && (s.added || s.changed || s.removed)) pend.push(i18n_t("app.write_confirm.sum_entries", s));
    if (s?.files) pend.push(i18n_t("app.write_confirm.sum_files"));
    if (s?.other) pend.push(i18n_t("app.write_confirm.sum_other"));
    if (!pend.length) pend.push(i18n_t("app.write_confirm.sum_unknown"));
    if (lines.length) lines.push(i18n_t("app.write_confirm.sum_with_pending"));
    lines.push(...pend);
  }
  document.getElementById("wc-title").textContent = i18n_t("app.write_confirm.title_" + mode);
  document.getElementById("wc-summary").innerHTML = lines.map((l) => `<div>${escapeHtml(l)}</div>`).join("");
  document.getElementById("wc-usage").textContent =
    i18n_t(mode === "file" ? "app.write_confirm.usage_file" : "app.write_confirm.usage_one");
  const hintKey = mode === "pending" ? "app.write_confirm.hint_pending"
    : mode === "lock" ? "app.write_confirm.hint_lock" : "";
  const hintEl = document.getElementById("wc-hint");
  hintEl.textContent = hintKey ? i18n_t(hintKey) : "";
  hintEl.classList.toggle("hidden", !hintKey);
  const labels = WRITE_CONFIRM_BUTTONS[mode];
  for (const [answer, id] of [["write", "wc-write"], ["later", "wc-later"], ["cancel", "wc-cancel"], ["discard", "wc-discard"]]) {
    const b = document.getElementById(id);
    b.classList.toggle("hidden", !labels[answer]);
    if (labels[answer]) b.textContent = i18n_t(labels[answer]);
  }
}

function openWriteConfirm(mode, opts = {}) {
  if (_wcResolve) _wcResolve("cancel");  // 前の確認は「やめる」として閉じる
  _wcMode = mode;
  _renderWriteConfirm(mode, opts);
  document.getElementById("write-confirm-bg").classList.remove("hidden");
  return new Promise((resolve) => { _wcResolve = resolve; });
}

for (const [id, answer] of [["wc-write", "write"], ["wc-later", "later"], ["wc-cancel", "cancel"], ["wc-discard", "discard"]]) {
  document.getElementById(id)?.addEventListener("click", () => {
    // 「変更を取り消す」は書き込み待ちの編集を捨てるので、もう一度だけ確かめる
    if (answer === "discard" && _wcMode === "pending" && !confirm(i18n_t("app.write_confirm.discard_confirm"))) return;
    document.getElementById("write-confirm-bg").classList.add("hidden");
    const resolve = _wcResolve;
    _wcResolve = null;
    _wcMode = null;
    resolve?.(answer);
  });
}

// 5 分たったとき・バッジを押したとき。
async function confirmPendingWrite() {
  if (_wcResolve || !_hasPendingWrite()) return;  // 別の確認が開いている / 書くものがない
  const answer = await openWriteConfirm("pending");
  if (answer === "write") await flushSaveDebounce();
  else if (answer === "later") snoozeConfirm();
  else if (answer === "discard") discardPendingChanges();
}

function discardPendingChanges() {
  if (!discardPending(state.vault)) {
    toast(i18n_t("app.write_confirm.discard_failed"), "err");
    return;
  }
  // 編集中の画面は取り消す前の中身を指しているので閉じる
  modalBg?.classList.add("hidden");
  renderList();
  try { renderRecordsList(); } catch (_) {}
  refreshHeader().catch(() => {});
  toast(i18n_t("app.write_confirm.toast_discarded"), "ok");
}

// 確認済みの操作 (端末名の変更・削除) をその場で書き込む。書き込み待ちの変更も一緒に
// 書かれる (確認画面にそう出している) ので、save-debounce を通して「書き込み待ち」の表示と取り消し先を揃える。
async function writeVaultNow(v) {
  scheduleSave(v);
  const r = await flushSaveDebounce();
  if (!r.ok) throw r.error;
  return r;
}

// 1 つの操作だけをその場で書き込み、書き込み待ちのほかの変更は待ちのまま残す (拡張機能からの保存など)。
// apply は最後に書き込んだ中身の写しと手元の vault の両方に当たる。
async function writeOnlyNow(apply, vault = state.vault) {
  const r = await writeOnlyThis(vault, apply);
  if (!r.ok) throw r.error;
  return r;
}

// 鍵の作り直しなど、vault-client がドライブ全体をその場で書き込む操作の前に呼ぶ。その書き込みには
// 書き込み待ちの変更も入るので、待ちがあれば先に確かめる (やめたら false)。書き込めたら
// markVaultWritten(state.vault) で書き込み済みに揃える。
async function confirmWriteWithPending(whatKey) {
  if (!_hasPendingWrite()) return true;
  return (await openWriteConfirm("direct", { what: i18n_t(whatKey) })) === "write";
}

// =====================================================================
// Phase 7.1-O: 409 version-conflict resolution modal
// =====================================================================
function _openVersionConflictModal() {
  const bg = document.getElementById("version-conflict-bg");
  if (!bg) return;
  bg.classList.remove("hidden");
  const status = document.getElementById("version-conflict-status");
  if (status) status.textContent = "";
}
function _closeVersionConflictModal() {
  const bg = document.getElementById("version-conflict-bg");
  if (bg) bg.classList.add("hidden");
}

document.getElementById("vc-cancel-btn")?.addEventListener("click", () => {
  resolveConflictCancel();
  _closeVersionConflictModal();
  toast(i18n_t("app.version_conflict.toast_cancelled") || "キャンセルしました。編集状態を維持しています。", "info", 4000);
});

document.getElementById("vc-reload-btn")?.addEventListener("click", async () => {
  const btn = document.getElementById("vc-reload-btn");
  const status = document.getElementById("version-conflict-status");
  btn.disabled = true;
  if (status) status.textContent = i18n_t("app.version_conflict.status_reloading") || "サーバの最新を取得中…";
  try {
    const r = await refreshFromServerLatest();
    if (r?.refreshed) {
      // session の vault は client-side で更新済 → UI 反映
      state.vault = r.vault;
      state.latestTxId = r.latestTxId;
      // ローカルの編集は破棄
      resolveConflictDiscardLocal();
      renderList();
      _closeVersionConflictModal();
      toast(i18n_t("app.version_conflict.toast_reloaded") || "✅ サーバの最新を読み込みました", "ok", 5000);
    } else {
      // refreshed=false (= server に新しい vault tx が無い、または同じ txid)
      // → conflict は別原因 (= server 側の corrupted state など)。
      //   このまま「上書き保存」を推奨するメッセージに切替
      if (status) status.textContent = i18n_t("app.version_conflict.status_no_newer") ||
        "サーバ側に新しい vault は見つかりませんでした。「このデバイスで上書き保存」を選んでください。";
    }
  } catch (e) {
    if (status) status.textContent = (i18n_t("app.version_conflict.status_reload_failed") ||
      "読込に失敗: ") + (e?.message || String(e));
  } finally {
    btn.disabled = false;
  }
});

document.getElementById("vc-overwrite-btn")?.addEventListener("click", async () => {
  const btn = document.getElementById("vc-overwrite-btn");
  const status = document.getElementById("version-conflict-status");
  btn.disabled = true;
  if (status) status.textContent = i18n_t("app.version_conflict.status_overwriting") || "上書き保存中…";
  try {
    const r = await resolveConflictOverwrite();
    if (r?.ok) {
      _closeVersionConflictModal();
      toast(i18n_t("app.version_conflict.toast_overwritten") || "✅ 上書き保存しました", "ok", 5000);
    } else {
      if (status) status.textContent = (i18n_t("app.version_conflict.status_overwrite_failed") ||
        "上書き失敗: ") + (r?.error?.message || "unknown");
    }
  } catch (e) {
    if (status) status.textContent = (i18n_t("app.version_conflict.status_overwrite_failed") ||
      "上書き失敗: ") + (e?.message || String(e));
  } finally {
    btn.disabled = false;
  }
});

// =====================================================================
// Password strength meter
// =====================================================================
function renderStrength(elId, pw) {
  const el = document.getElementById(elId);
  const s = passwordStrength(pw);
  const pct = [0, 25, 50, 75, 100][s];
  const color = ["", "#DC2626", "#F59E0B", "#65A30D", "#10B981"][s];
  el.style.width = `${pct}%`;
  el.style.background = color;
}

// =====================================================================
// Create Vault flow
// =====================================================================
// 2026-11-08: 作る画面と変える画面はダイスの言葉 8 語だけなので、passwordStrength は使わない
//   (強さは部品の中で「8 語 · 約 83 ビット」、並べ替えたら「約 67 ビット以上」と出す。設計書 6.8 節)。
//   passwordStrength は、エントリのパスワード (m-strength) にだけ残る。

// =====================================================================
// ダイスの言葉 (設計書 6 章)
//   作る / 変える: mountMasterCreate (8 語だけ。確認が済むと隠した 2 つの欄に英語の文字列が入る)
//   今のマスターを入れる: mountMasterInput (「ダイスの言葉」と「文字で入力」を切り替える。
//     文字で入力は元の <input type="password"> そのままで、何も正規化しない)
// =====================================================================
function _setHiddenPw(ids, v) {
  for (const id of ids) { const el = document.getElementById(id); if (el) el.value = v; }
}
// 2026-11-15: マスターの QR (設計書 7 章「マスターを QR で印刷・読み取り」の 1・2)
//   印刷: 紙のマスターのメモに載せる QR の SVG を作る (作る画面・変える画面・設定の「マスターを紙に残す」)。
//     中身は dicewords-ui の masterQrText (arpass-master:v1:d: / t:)。 マスターの QR を作るのはここだけ (lint:security の 35)。
//   読み取り: 今のマスターの欄 (解錠・端末の追加・設定の今のマスター) の「📷 QR」。 2 段階認証の QR と同じ読み取りの画面
//     (openQrScanForTarget) を使い、 読んだ文字列だけを返す。 カメラの画像はどこにも保存しない (qr.js)。
//     やめたとき (キャンセル) は返さない (欄はそのまま)。
//   2026-11-15: 同期にした (印刷は押した処理の中ですぐ行うため)。 引数は masterQrText の結果 (QR に入れる文字列)。
function _makeMasterQrSvg(qrText) {
  return generateMasterQrSvg(qrText);
}
// 2026-11-15: 設定の「📸 画像で保存」の画像に描く QR (中身は _makeMasterQrSvg と同じ)。 lint:security の 35
function _makeMasterQrCanvas(qrText) {
  const c = document.createElement("canvas");
  drawMasterQrOnCanvas(c, qrText);
  return c;
}

// ---------------------------------------------------------------------------
// 2026-11-15: 印刷 (Recovery キット・マスターのメモ) の共通の決まり。 iPhone の Safari で、 空の紙が出る・2 回目から出ない、 を直した。
//   ・押したその処理の中で、 紙を同期で作ってすぐ window.print() を呼ぶ。 requestAnimationFrame や await (パスキーなど) を
//     挟むと、 Safari が「このWebサイトから自動的に印刷することは禁止されています」として止める (シミュレーターで確認)。
//   ・時計や afterprint で紙を消さない。 iPhone は window.print() からすぐ戻り、 印刷の画面を後から作る (実際に印刷するときに
//     描き直すこともある)。 前は 500 ms / 1000 ms で消していたので、 空の紙になった。 消すのは画面を離れるとき
//     (画面の切り替え・閉じる・続ける・pagehide) と、 次の印刷の前 (_clearPrintPages)。
//   ・印刷するのは中身を入れた紙だけ (body.pek-printing = Recovery キット、 body.dw-printing = マスターのメモ)。 どちらでもない
//     ときにブラウザのメニューから印刷しても、 画面も空の型も出さず、 案内の 1 行だけ (app.html の @media print)。
//   ・iPhone のアプリ (WKWebView) では window.print() が何もしないので、 押したら案内を出す (_beforePrint)。
//   ・2026-11-16: iPhone / iPad app builds that have the native print handler (webkit.messageHandlers.arpassPrint)
//     print through it instead: the paper is prepared exactly as above, then _printNow posts a message and the app
//     opens the system print sheet (UIPrintInteractionController + the web view's print formatter, which uses the
//     @media print CSS below). Older app builds without the handler keep the note above.
// ---------------------------------------------------------------------------
function _clearPrintPages() {
  try { clearEmergencyKit(); } catch (_) {}
  try { clearMasterMemo(); } catch (_) {}
}
//   ・iPhone / iPad の Safari は、 同じページで 2 回目からの印刷を「このWebサイトから自動的に印刷することは禁止されています」
//     (無視 / 許可) で止める (押した処理の中で呼んでも。 シミュレーターで確認)。 「許可」を押せば中身の入った紙が出るので、
//     2 回目からは「許可」を押すよう案内を出す。
let _printsThisPage = 0;
function _isIosWeb() {
  try {
    const ua = navigator.userAgent || "";
    return /iPhone|iPad|iPod/.test(ua) || (/Macintosh/.test(ua) && (navigator.maxTouchPoints || 0) > 1);
  } catch { return false; }
}
function _iosPrintHandler() {
  try { return globalThis.webkit?.messageHandlers?.arpassPrint || null; } catch { return null; }
}
// The iPhone app can't print: an app build without the native print handler (1.1.0 and older)
function _iosAppCantPrint() {
  return _inIosApp() && !_iosPrintHandler();
}
function _beforePrint() {
  if (_iosAppCantPrint()) { toast(i18n_t("app.print.ios_app"), "warn", 9000); return false; }
  _clearPrintPages();
  // Safari's "blocked from automatically printing" prompt never comes up with the app's native print sheet
  if (_printsThisPage++ >= 1 && _isIosWeb() && !_iosPrintHandler()) toast(i18n_t("app.print.ios_allow"), "info", 9000);
  return true;
}
// The button that was tapped last, as the iPad popover anchor for the app's print sheet (read when printing).
let _lastTapEl = null;
document.addEventListener("click", (e) => { _lastTapEl = e.target; }, true);
function _printAnchor() {
  try {
    const b = _lastTapEl?.closest?.("button") || null;
    if (!b || !b.isConnected) return null;
    const r = b.getBoundingClientRect();
    return { x: r.left + window.scrollX, y: r.top + window.scrollY, w: r.width, h: r.height };   // document CSS px
  } catch { return null; }
}
// Print the paper that was just prepared (body.pek-printing / body.dw-printing). Synchronous, called in the same
//   handler that prepared it. job: "recovery-kit" | "master-memo" (the app names the print job / PDF after it).
function _printNow(job) {
  const h = _iosPrintHandler();
  if (h) {
    try { h.postMessage({ job, anchor: _printAnchor() }); return; }
    catch (e) { console.warn("[print] native print handler failed:", e?.message || e); }
  }
  window.print();
}
const _printMasterMemoNow = () => _printNow("master-memo");
window.addEventListener("pagehide", () => _clearPrintPages());
function _scanMasterQr() {
  return new Promise((resolve) => openQrScanForTarget(null, (text) => resolve(text)));
}
// 2026-11-16: 作る画面・変える画面 (mountMasterCreate) の「📸 画像で保存」と、 確認の「📷 QR を読み取る」。
//   八巻さん「今って、新規作成の時、印刷だけできますよね。ここで画像で保存もできていいのでは？そして、紙に書いたの次の入力で
//   やはりQRの読み込みボタンをつけると楽です。」→「画像とQRを足す」。 画像は設定の「マスターを見る」と同じもの
//   (_renderMasterPng。 紙の言語の 8 語と QR)。 渡し方も同じ (_saveMasterPng)。 作るのは新規作成・設定のマスターの変更・
//   Recovery で開けたあとの新しいマスターの 3 か所
async function _makeMasterPngFor(master, lang) {
  const d = await masterForDisplay(master, lang);
  return _renderMasterPng(d, await masterQrText(master));
}
const _MASTER_CREATE_EXTRAS = {
  makeImage: (master, lang) => _makeMasterPngFor(master, lang),
  saveImage: (png) => _saveMasterPng(png),
  scanQr: _scanMasterQr,
};
// 8 つの欄で打ったときの単語表の言語 (文字の欄で打ったときは null)。 マスターの写しに入れて、 同じ言語で印刷する
function _diceLangOf(id) {
  const d = _dice.inputs[id];
  return d && d.mode === "dice" ? (d.diceLang || null) : null;
}
function _diceMasterInput(id, submitBtnId) {
  if (_dice.inputs[id]) return _dice.inputs[id];
  const el = document.getElementById(id);
  if (!el) return null;
  _dice.inputs[id] = mountMasterInput(el, {
    tr: i18n_t,
    uiLang: i18n_getLang(),
    onSubmit: submitBtnId ? () => document.getElementById(submitBtnId)?.click() : undefined,
    scanQr: _scanMasterQr,
  });
  return _dice.inputs[id];
}
function _clearDiceMasterInput(id) {
  try { _dice.inputs[id]?.clear(); } catch {}
}
// 説明を画面の上に重ねて出すリンク (2026-11-13 八巻さん)。<a data-help-overlay="<名前>"> を押すと、下の _HELP_OVERLAYS の
//   見出しと本文 (読み込み済みの辞書の文。ヘルプなどのページと同じ) を重ねて出す。閉じれば元の画面のまま。
//   ほかのページへ移ると作りかけの画面が消える (iPhone アプリの WebView は target=_blank でも同じ画面に読み込む。
//   help.html / index.html は frame-ancestors 'none' で iframe にできない) ので、ページは開かない。
//   href はそのページの節 (言語ごとの静的ページ) を指す (⌘ / Ctrl などを押して新しいタブで開くとき用)。
const _HELP_OVERLAYS = {
  // 「なぜダイスの言葉なのか」: 新しいマスターを作る画面 (作成・設定のマスターの変更・Recovery で開けたあとの新しいマスター)。
  //   ヘルプのダイスの言葉の節 (#dice-words。最初の見出しが「どうしてダイスの言葉なのか」)
  dice: { title: "help.dice_h2", body: "help.dice_body_html", page: "help.html#dice-words" },
  // 「なぜ Passkey 必須なのか」: 作成画面の「お使いのブラウザは Passkey (WebAuthn PRF) に対応していません」の中。
  //   ヘルプに専用の節がないので、トップページのよくある質問 10 (Passkey が使えない端末でも利用できますか？) を出す
  passkey: { title: "lp.faq.q10", body: "lp.faq.a10", page: "index.html#faq" },
};
function _helpOverlayUrl(name) {
  const lang = i18n_getLang();
  return (lang === "ja" ? "" : "/" + lang) + "/" + _HELP_OVERLAYS[name].page;
}
function _diceWhyLink() {
  const a = document.createElement("a");
  a.setAttribute("data-help-overlay", "dice");
  a.href = _helpOverlayUrl("dice");
  a.setAttribute("data-i18n", "app.create.link_why_dice");
  a.textContent = i18n_t("app.create.link_why_dice");
  return a;
}
// mountMasterCreate の説明 (introKey) の代わりに、説明 + 「なぜダイスの言葉なのか」の行を作る
function _diceIntroWithWhy(introKey) {
  const p = document.createElement("p");
  p.className = "dw-hint";
  if (introKey) {
    const s = document.createElement("span");
    s.setAttribute("data-i18n", introKey);
    s.textContent = i18n_t(introKey);
    p.append(s, " ");
  }
  p.append(_diceWhyLink());
  return p;
}
function _openHelpOverlay(name) {
  const spec = _HELP_OVERLAYS[name];
  if (!spec || document.getElementById("help-overlay")) return;
  if (!document.getElementById("help-overlay-style")) {
    const st = document.createElement("style");
    st.id = "help-overlay-style";
    st.textContent = `
#help-overlay h3 { font-size: 15px; margin: 18px 0 6px; color: var(--deep-blue, #1E3A8A); }
#help-overlay h3:first-child { margin-top: 4px; }
#help-overlay p, #help-overlay li, #help-overlay .help-overlay-body { font-size: 14px; line-height: 1.7; }
#help-overlay p { margin: 6px 0; }
#help-overlay ul { padding-left: 20px; margin: 6px 0; }
#help-overlay .step { counter-reset: step; }
#help-overlay .step > div { position: relative; padding: 10px 12px 10px 46px; margin-bottom: 8px; border: 1px solid #E2E8F0; border-radius: 8px; font-size: 14px; line-height: 1.6; }
#help-overlay .step > div::before { counter-increment: step; content: counter(step); position: absolute; left: 12px; top: 10px;
  width: 24px; height: 24px; border-radius: 50%; background: #7C3AED; color: #fff; display: flex; align-items: center; justify-content: center; font-weight: 700; font-size: 13px; }`;
    document.head.appendChild(st);
  }
  const overlay = document.createElement("div");
  overlay.id = "help-overlay";
  // _promptNewMasterPassword (z-index 9999) の上にも出す
  overlay.style.cssText = "position:fixed; inset:0; background:rgba(0,0,0,0.5); z-index:10000; display:flex; align-items:center; justify-content:center; padding:16px;";
  const box = document.createElement("div");
  box.setAttribute("role", "dialog");
  box.setAttribute("aria-modal", "true");
  box.style.cssText = "background:white; border-radius:12px; padding:20px; max-width:640px; width:100%; max-height:92vh; overflow:auto; box-shadow:0 8px 32px rgba(0,0,0,0.2); color:#1E293B; font-family:inherit;";
  const h = document.createElement("h2");
  h.style.cssText = "margin:0 0 6px; font-size:18px;";
  h.textContent = i18n_t(spec.title);
  const body = document.createElement("div");
  body.className = "help-overlay-body";
  body.innerHTML = i18n_t(spec.body); // 自前の辞書の文 (help.html / index.html の data-i18n-html と同じ)
  const row = document.createElement("div");
  row.style.cssText = "display:flex; justify-content:flex-end; margin-top:14px; position:sticky; bottom:-20px; background:white; padding:10px 0 0;";
  const closeBtn = document.createElement("button");
  closeBtn.type = "button";
  closeBtn.style.cssText = "padding:8px 18px; border:0; background:#2563eb; color:white; border-radius:6px; cursor:pointer; font-size:14px;";
  closeBtn.textContent = i18n_t("common.close") || "閉じる";
  row.append(closeBtn);
  box.append(h, body, row);
  overlay.append(box);
  document.body.append(overlay);
  const close = () => { document.removeEventListener("keydown", onKey, true); overlay.remove(); };
  const onKey = (e) => { if (e.key === "Escape") { e.stopPropagation(); close(); } };
  document.addEventListener("keydown", onKey, true);
  closeBtn.addEventListener("click", close);
  overlay.addEventListener("click", (e) => { if (e.target === overlay) close(); });
}
document.addEventListener("click", (e) => {
  const a = e.target?.closest?.("a[data-help-overlay]");
  if (!a) return;
  if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return; // 新しいタブ・窓で開く操作はそのまま
  e.preventDefault();
  _openHelpOverlay(a.getAttribute("data-help-overlay"));
});
function _refreshHelpOverlayHrefs() {
  for (const a of document.querySelectorAll("a[data-help-overlay]")) {
    const name = a.getAttribute("data-help-overlay");
    if (_HELP_OVERLAYS[name]) a.href = _helpOverlayUrl(name);
  }
}
_refreshHelpOverlayHrefs(); // app.html に書いてあるリンク (言語ごとのページへ)
onLangChange(_refreshHelpOverlayHrefs);

function _mountDiceWordsFor(viewName) {
  if (viewName === "create" && !_dice.create) {
    const host = document.getElementById("create-dice");
    if (host) {
      _dice.create = mountMasterCreate(host, {
        tr: i18n_t,
        uiLang: i18n_getLang(),
        introKey: null, // 上の app.create.guide_text_dice が同じことを言うので出さない
        onConfirmed: (m) => _setHiddenPw(["create-pw", "create-pw2"], m),
        onInvalidate: () => _setHiddenPw(["create-pw", "create-pw2"], ""),
        makeQrSvg: _makeMasterQrSvg,
        beforePrint: _beforePrint,
        print: _printMasterMemoNow,
        ..._MASTER_CREATE_EXTRAS,
      });
    }
  }
  if (viewName === "unlock") _diceMasterInput("unlock-pw", "unlock-btn");
  if (viewName === "restore") _diceMasterInput("restore-pw");
  if (viewName === "deviceAddRedeem") _diceMasterInput("dar-master", "dar-submit");
}
function _mountDiceWordsInSettings() {
  if (!_dice.secPw) {
    const host = document.getElementById("sec-pw-dice");
    if (host) {
      host.append(_diceIntroWithWhy("app.dice.change_intro"));
      _dice.secPw = mountMasterCreate(host, {
        tr: i18n_t,
        uiLang: i18n_getLang(),
        introKey: null, // 説明は上の行 (「なぜダイスの言葉なのか」のリンクつき)
        onConfirmed: (m) => _setHiddenPw(["sec-pw-new", "sec-pw-new2"], m),
        onInvalidate: () => _setHiddenPw(["sec-pw-new", "sec-pw-new2"], ""),
        makeQrSvg: _makeMasterQrSvg,
        beforePrint: _beforePrint,
        print: _printMasterMemoNow,
        ..._MASTER_CREATE_EXTRAS,
      });
    }
  } else {
    _dice.secPw.reset();
  }
  _diceMasterInput("sec-pk-pw");
  _diceMasterInput("sec-rs-pw");
  _diceMasterInput("sec-mp-pw");
  _diceMasterInput("sec-ra-pw");
  _clearDiceMasterInput("sec-ra-pw");
  _clearDiceMasterInput("sec-pk-pw");
  _clearDiceMasterInput("sec-rs-pw");
  _clearDiceMasterInput("sec-mp-pw");
  document.getElementById("sec-mp-err")?.classList.add("hidden");
  _mpHideView();
  _mpRender();
}
// 設計書 6.7: 今のマスター (自分で決めたもの) で開いた人には、ダイスの言葉への変更を勧めるだけ。
//   「あとで」で閉じたら、その端末・そのドライブでは 30 日出さない。
const _DICE_RECOMMEND_LS = "arpass.diceWords.recommendLater.";
function _maybeRecommendDiceMaster(usedTextField) {
  try {
    document.getElementById("dice-recommend")?.remove();
    if (!usedTextField) return;
    const pid = _getActiveProfileIdForDice() || "default";
    const later = Number(localStorage.getItem(_DICE_RECOMMEND_LS + pid) || 0);
    if (later && Date.now() - later < 30 * 24 * 3600 * 1000) return;
    const box = document.createElement("div");
    box.id = "dice-recommend";
    box.style.cssText = "margin:10px 0; padding:12px 14px; background:#F5F3FF; border:1px solid #DDD6FE; border-radius:8px; font-size:13px; line-height:1.6;";
    const t = document.createElement("strong"); t.textContent = i18n_t("app.dice.recommend_title");
    const b = document.createElement("p"); b.style.cssText = "margin:4px 0 8px;"; b.textContent = i18n_t("app.dice.recommend_body");
    const go = document.createElement("button"); go.type = "button"; go.className = "btn-primary"; go.style.cssText = "padding:6px 12px; font-size:13px; margin-right:8px;";
    go.textContent = i18n_t("app.dice.recommend_change");
    const no = document.createElement("button"); no.type = "button"; no.className = "btn-outline"; no.style.cssText = "padding:6px 12px; font-size:13px;";
    no.textContent = i18n_t("app.dice.recommend_later");
    go.addEventListener("click", () => {
      box.remove();
      openSettingsAt("sec-pw", { smooth: true });
    });
    no.addEventListener("click", () => {
      try { localStorage.setItem(_DICE_RECOMMEND_LS + pid, String(Date.now())); } catch {}
      box.remove();
    });
    box.append(t, b, go, no);
    const anchor = document.getElementById("lifecycle-banner");
    anchor?.parentNode?.insertBefore(box, anchor.nextSibling);
  } catch (e) { console.warn("[dicewords] recommend:", e?.message ?? e); }
}

// 解錠の失敗のあと、もう一度入れやすいようにマスターの欄へ戻る
function _focusUnlockMaster() {
  const mi = _dice.inputs["unlock-pw"];
  if (mi && mi.mode === "dice") { mi.focus(); return; }
  const pwInput = document.getElementById("unlock-pw");
  if (pwInput) { pwInput.focus(); pwInput.select(); }
}

// Stage 2 Phase C (fail-closed): 鍵は Rust (WASM) の opaque handle でしか扱わない (JS 側の代替経路なし)。
//   暗号モジュールを読み込めない環境 (古いブラウザ / WebAssembly 無効 / 取得失敗) では解錠・作成を
//   始めないよう、 起動時に確認して案内を出し、 入口のボタンを止める (vault-client 側も入口で拒否する)。
(async function initCryptoCoreCheck() {
  try {
    await ensureRustCrypto();
  } catch (e) {
    console.error("[crypto-core] unavailable — unlock/create disabled:", e?.message || e);
    const key = "app.error.crypto_core_unavailable";
    const tr = i18n_t(key);
    const msg = (tr && tr !== key) ? tr : (e?.message || key);
    let bar = document.getElementById("crypto-core-unavailable");
    if (!bar) {
      bar = document.createElement("div");
      bar.id = "crypto-core-unavailable";
      bar.setAttribute("role", "alert");
      bar.style.cssText = "position:sticky; top:0; z-index:9999; padding:12px 16px; background:#FEE2E2; color:#991B1B; font-size:14px; line-height:1.5; border-bottom:1px solid #FCA5A5;";
      const span = document.createElement("span");
      span.setAttribute("data-i18n", key);  // 辞書ロード後の applyTranslations で翻訳が入る
      bar.append("⚠️ ", span);
      document.body.prepend(bar);
    }
    bar.querySelector("span").textContent = msg;
    for (const id of ["unlock-btn", "unlock-pw-rs-btn", "unlock-pk-rs-btn", "create-btn",
                      "hwkey-create-btn", "restore-btn", "restore-passkey-btn", "restore-deep-recovery-btn"]) {
      const b = document.getElementById(id);
      if (b) { b.disabled = true; b.title = msg; }
    }
  }
})();

// v4.1: Passkey + WebAuthn PRF is mandatory. Block the entire signup flow
// when the environment doesn't support it, so the user doesn't get a
// half-finished registration that can't proceed past the PRF check during
// the Passkey ceremony.
(function initPasskeyAvailability() {
  const supported = isPasskeySupported() && isSecureContextOk() && isPRFCapable();
  if (!supported) {
    document.getElementById("passkey-unavailable")?.classList.remove("hidden");
    const createBtn = document.getElementById("create-btn");
    if (createBtn) {
      createBtn.disabled = true;
      createBtn.title = i18n_t("app.error.passkey_unsupported_signup");
      createBtn.style.opacity = "0.5";
      createBtn.style.cursor = "not-allowed";
    }
    // Disable the input fields too so the user doesn't waste time typing.
    for (const id of ["create-pw", "create-pw2"]) {
      const el = document.getElementById(id);
      if (el) { el.disabled = true; el.placeholder = i18n_t("app.error.use_supported_device"); }
    }
  }
})();

// Phase 6.7-3 / 6.8.42: Cloudflare Turnstile state — explicit render + destroy 対応。
// token は signup 時に backend へ送る。signup view を離れたら widget を破棄して
// PAT challenge / iframe / worker を完全停止 (console noise 防止)。
let _turnstileToken = null;
let _turnstileWidgetId = null;
let _turnstileScriptLoaded = false;
let _turnstileCurrentContainerId = null;  // Phase 7.5k: widget が今 render されている container id
window.arpassTurnstileCallback = (token) => { _turnstileToken = token; };
window.arpassTurnstileError = () => { _turnstileToken = null; };
window.arpassTurnstileExpired = () => { _turnstileToken = null; };

// Phase 6.8.42: explicit render mode に変更。
// 旧 (auto-render) では widget が一度 render されると iframe/worker が残り続けて
// signup view を離れても challenge の通信と CSP error 警告が継続していた。
// explicit mode で widgetId を保持 → showView() で create 以外に遷移時に
// _destroyTurnstile() で完全破棄 → 即座に noise 停止。
//
// meta タグの sitekey が空なら Turnstile 完全無効化 (dev/staging 互換)。
function _initTurnstileSiteKey() {
  const meta = document.querySelector('meta[name="turnstile-sitekey"]');
  const siteKey = meta?.getAttribute("content")?.trim();
  // Phase 7.5j: hwkey signup view にも Turnstile widget 追加。 active な view の
  //   container を選ぶ (= 非 hidden ancestor を持つ方)。
  const containers = [
    document.querySelector("#turnstile-container"),
    document.querySelector("#hwkey-turnstile-container"),
  ].filter(Boolean);
  const container = containers.find((c) => {
    let el = c;
    while (el) {
      if (el.classList?.contains("hidden")) return false;
      el = el.parentElement;
    }
    return true;
  }) || containers[0];
  if (!siteKey) {
    containers.forEach((c) => c.remove());
    return;
  }

  // Phase 7.5k: widget が既に render 済みで、 かつ container が変わってない (= 同じ view 再表示)
  //   なら reset で challenge 更新するだけ。 container が変わっていたら (例: create → create-hwkey
  //   遷移) widget を destroy して新 container に re-render する。
  if (_turnstileWidgetId !== null && window.turnstile) {
    if (_turnstileCurrentContainerId === container?.id) {
      try { window.turnstile.reset(_turnstileWidgetId); } catch {}
      return;
    }
    // container が変わった → 古い widget を destroy して fall through で re-render
    try { window.turnstile.remove(_turnstileWidgetId); } catch {}
    _turnstileWidgetId = null;
    _turnstileToken = null;
  }

  // 初回: api.js を explicit render mode で load (?render=explicit)
  if (!_turnstileScriptLoaded) {
    _turnstileScriptLoaded = true;
    window.arpassTurnstileOnload = () => _renderTurnstile(siteKey, container);
    const script = document.createElement("script");
    script.src = "https://challenges.cloudflare.com/turnstile/v0/api.js?onload=arpassTurnstileOnload&render=explicit";
    script.async = true;
    script.defer = true;
    document.head.appendChild(script);
    return;
  }

  // 2 回目以降 (script 既 load 済 + widget 未 render = destroy 後の再表示) → 直接 render
  _renderTurnstile(siteKey, container);
}

function _renderTurnstile(siteKey, container) {
  if (!window.turnstile || !container) return;
  const widget = container.querySelector(".cf-turnstile");
  if (!widget) return;
  try {
    _turnstileWidgetId = window.turnstile.render(widget, {
      sitekey: siteKey,
      callback: window.arpassTurnstileCallback,
      "error-callback": window.arpassTurnstileError,
      "expired-callback": window.arpassTurnstileExpired,
      theme: "light",
      appearance: "always",  // Phase 7.5i: iPhone Safari で widget 非表示が token 取得失敗を起こすため常時表示に変更
      // Phase 7.5ZD: arpass UI 言語を Turnstile に渡す (= OS/ブラウザ言語ではなく arpass 設定に追従)
      //   Cloudflare Turnstile 対応コード: ar, bg, cs, da, de, el, en, es, fa, fi, fr,
      //     hi, hu, id, it, ja, ko, nl, no, pl, pt-BR, ro, ru, sk, sl, sv, th, tl, tr,
      //     uk, vi, zh-cn, zh-tw (小文字)
      //   arpass の 16 言語 中、 zh-CN / zh-TW のみ大文字小文字を変換。 他は完全一致。
      language: (() => {
        const al = (i18n_getLang() || "en").toLowerCase();
        // arpass の "zh-CN" → "zh-cn"、 "pt-BR" → "pt-br"
        return al;
      })(),
    });
    _turnstileCurrentContainerId = container.id;  // Phase 7.5k: view 切替検知用
  } catch (e) {
    console.warn("[turnstile] render failed:", e?.message);
  }
}

// Phase 6.8.42: signup view を離れた時に呼ばれる。widget + iframe + worker を破棄。
function _destroyTurnstile() {
  if (_turnstileWidgetId !== null && window.turnstile) {
    try { window.turnstile.remove(_turnstileWidgetId); }
    catch (e) { console.warn("[turnstile] remove failed:", e?.message); }
    _turnstileWidgetId = null;
    _turnstileToken = null;
    _turnstileCurrentContainerId = null;  // Phase 7.5k
  }
}
// Phase 6.8.40: page init での即時 init を撤去。
// showView("create") (= signup view 表示) で lazy init する。
// 他 view (unlock / vault 等) では Turnstile を一切 load しない。
// _initTurnstileSiteKey();

document.getElementById("create-btn").addEventListener("click", async () => {
  const pw  = document.getElementById("create-pw").value;
  const pw2 = document.getElementById("create-pw2").value;
  const err = document.getElementById("create-error");
  err.classList.add("hidden");
  // envelope v7: Master 最低長 8 文字ルールを撤廃 (短い Master も可。docs/envelope-v7-spec.md §10)。
  //   空のみ不可 — 空にすると 2-of-3 の w.a が Recovery 単独扉に縮退するため。
  if (!pw) {
    // ダイスの言葉の確認 (紙を見ながら 1 回打つ) がまだ
    err.textContent = i18n_t("app.dice.need_confirm");
    err.classList.remove("hidden");
    return;
  }
  if (pw !== pw2) {
    err.textContent = i18n_t("app.error.passwords_not_match");
    err.classList.remove("hidden");
    return;
  }
  const btn = document.getElementById("create-btn");
  btn.disabled = true;
  // Phase 6.7-12: ここで innerHTML を直接書いていた日本語ハードコードを i18n 化。
  btn.innerHTML = `<span class="spin"></span> ${i18n_t("app.button.passkey_registering")}`;
  const _fu = _pkFollowup(btn);   // 2 回目の認証の案内
  // Phase 7.1-W hotfix (2026-06-06): 補完 createProfile した profile id を catch から
  //   見るため try 外に宣言。 createVault 失敗時に deleteProfile で rollback する。
  let _createdProfileIdForRollback = null;
  try {
    // v5: createVault(password, displayName, captchaToken, opts)
    //   → captchaToken は env (TURNSTILE_SITE_KEY/SECRET_KEY) 設定時のみ必要、
    //      未設定 dev/staging では null でも server 側 skip される。
    // Phase 7.1-G: 招待 URL があれば mode="business" で createVault
    // Phase 7.1-W: createVault は readMeta/writeMeta を呼ぶので必ず active profile が
    //   設定されている必要がある。picker 経由なら既に active 済だが、URL 直叩きや
    //   完全新規の場合は前段の routing で profile が未作成のため、ここで補完作成する。
    {
      const profMod = await import("/lib/profiles.js?v=3b8088da");
      if (!profMod.getActiveProfileId()) {
        const kind = _inviteCode ? "corp" : "personal";
        const prof = profMod.createProfile({ kind });
        profMod.setActiveProfileId(prof.id);
        _createdProfileIdForRollback = prof.id;
      }
    }
    const displayName = _defaultPasskeyDisplayName();
    // Phase 7.2-B (α): business mode は encryptVaultBusiness が companyId を要する
    // ので、 createVault 前に lookup-code で resolve しておく。
    let createOpts = {};
    if (_inviteCode) {
      try {
        const lookupRes = await fetch("/api/corp/lookup-code?code=" + encodeURIComponent(_inviteCode));
        const lookupJ = await lookupRes.json().catch(() => ({}));
        if (!lookupRes.ok || !lookupJ.ok) {
          throw new Error(lookupJ.error || "invite code not found");
        }
        // Phase 7.2-B v2.6 hotfix: 招待コード経由の signup は必ず member。
        //   member は K1 を持たないため、 placeholder (ZERO_K1) で envelope を作り、
        //   admin の K1 配布後に tryTransitionFromPending で実 K1 に置換する。
        //   この k1Pending=true 指定がないと encryptVaultBusiness が random K1 を生成し、
        //   admin が配る K1 (= 別値) で復号できない致命的バグになる。
        // Phase 7.2-B/D hotfix (2026-06-05): inviteCode も createVault 経由で writeEnvelope に渡す。
        //   server 側で未 member 時の atomic 登録に使う。
        createOpts = { mode: "business", companyId: lookupJ.companyId, k1Pending: true, inviteCode: _inviteCode };
      } catch (lookupErr) {
        toast("招待コードの会社情報が取得できません: " + (lookupErr?.message || lookupErr), "error", 14000);
        return;
      }
    }
    // 2026-07-12: Turbo Payment Service 障害中 (= server が直近5分に upload_failed を記録)
    //   なら、最初から <100KiB sponsored パディングで作成する。createVault は途中で
    //   再暗号化すると signing 鍵が変わり register 済み pubkey と不整合になるため、
    //   事前判定方式 (saveVault と違い書き込み失敗後の retry は不可)。
    try {
      const _hr = await fetch("/api/status", { signal: AbortSignal.timeout(4000) });
      const _hj = await _hr.json();
      if (_hj?.storage_down) enableEmergencyPad();
    } catch (_) { /* status 取得失敗は通常パディングで続行 */ }
    // 2026-11-15: マスターの写しに入れる言語 (作る画面で選んだ紙の言語)
    if (!createOpts.mode) createOpts.masterLang = _dice.create?.lang ?? null;
    const { vault, latestTxId, recoverySecret } = await createVault(pw, displayName, _turnstileToken, { ...createOpts, ..._fu.opts });
    // Phase 7.1-W: signup 完了 → profile metadata を vault.mode に合わせて更新
    try {
      const profMod = await import("/lib/profiles.js?v=3b8088da");
      const activeId = profMod.getActiveProfileId();
      if (activeId) {
        const kind = (vault?.mode === "admin") ? "admin"
                   : (vault?.mode === "business") ? "corp"
                   : "personal";
        profMod.updateProfile(activeId, { kind, companyId: vault?.companyId || undefined });
      }
    } catch (e) { console.warn("[profile] post-signup relabel failed:", e?.message); }
    state.password = pw;
    state.vault = vault;
    state.latestTxId = latestTxId;
    // 作り終えたら、画面と隠した欄からダイスの言葉を消す
    try { _dice.create?.reset(); } catch {}
    _setHiddenPw(["create-pw", "create-pw2"], "");
    await refreshHeader();
    renderList();

    // Stage G9 hotfix (2026-06-06): _businessJoinAndDeposit 呼び出しを撤去。
    //   旧 α-pre design では (a) /api/corp/join で会社加入 + (b) Recovery を admin に
    //   deposit していたが、 α 以降は (a) は /api/write の inviteCode option で
    //   atomic 化 (Phase 7.2-B/D hotfix)、 (b) は廃止 (= 社員自身が Recovery 保管)。
    //   よってここで join+deposit を再実行する必要は無い。 残しておくと invite が
    //   消費済のため必ず "Invite code not found" 404 になり、 "Recovery 送信失敗"
    //   という存在しない動作のエラー文言で user を混乱させていた。
    const businessDepositOk = !!_inviteCode;  // signup 成功 = atomic 加入も成功

    // Phase 7.1-AB: business signup (= _inviteCode あり) では Recovery 文字列を
    // 社員に絶対表示しない (admin が一元管理する設計)。deposit が成功していれば
    // admin に Recovery 預け入れ済、失敗ならエラー toast で通知済。いずれにせよ
    // vault は Arweave に書込済なので vault 画面に進める。
    if (_inviteCode) {
      // Phase 7.2-B (α): business signup でも Recovery を社員に表示する
      //   (= 旧 design は deposit で admin に送って隠していたが、 α では社員自身が保管)
      document.getElementById("invite-banner")?.remove();
      _inviteCode = null;
      _applyBusinessSignupUI();
      if (businessDepositOk) {
        toast(i18n_t("app.business.toast.signup_complete") ||
              "✅ 会社の Vault を作成しました。 Recovery を必ず保管してください。",
              "ok", 8000);
      }
      // Personal mode と同じ Recovery 表示フローへ
      if (recoverySecret) {
        document.getElementById("rs-box").textContent = recoverySecret;
        document.getElementById("rs-qr").innerHTML = generateQrSvg(recoverySecret);
        document.getElementById("rs-confirm").checked = false;
        document.getElementById("rs-continue").disabled = true;
        showView("recoveryShow");
      } else {
        initSaveFlow();
        showView("vault");
      }
    } else if (recoverySecret) {
      // Personal/Admin: ONE TIME Recovery 表示画面
      document.getElementById("rs-box").textContent = recoverySecret;
      document.getElementById("rs-qr").innerHTML = generateQrSvg(recoverySecret);
      document.getElementById("rs-confirm").checked = false;
      document.getElementById("rs-continue").disabled = true;
      toast(i18n_t("app.toast.vault_created_3fa"), "ok");
      showView("recoveryShow");
    } else {
      // v4.1: createVault は必ず Recovery Secret を返すべき (Passkey 必須化済み)。
      // ここに来た場合は何かが想定外なので、念のため vault 画面に進めつつ警告。
      console.warn("createVault did not return a Recovery Secret — unexpected post-v4.1");
      // Phase 6.7-9: ここでも initSaveDebounce 必要 (rs-continue 経由しないため)
      initSaveFlow();
      toast(i18n_t("app.toast.vault_created"), "ok");
      showView("vault");
    }
  } catch (e) {
    // PRF 非対応端末 (iOS/iPadOS < 18.4 等): 生の "PRF extension required..." では
    //   何が問題か伝わらないので、 OS 更新を促す分かりやすい案内に差し替える。
    if (_showPasskeyFollowupFailed(err, e, "create")) {
      // 2 回目の認証が終わらなかった (パスキーは保管場所にあるが、 ドライブはまだ作っていない)
    } else if (e?.code === "prf_unsupported" || /PRF extension required/i.test(e?.message || "")) {
      err.textContent = i18n_t("app.error.prf_unsupported");
      err.classList.remove("hidden");
      document.getElementById("passkey-unavailable")?.classList.remove("hidden");
    } else if (_isStorageOutageError(e)) {
      // 2026-07-12: Turbo/Arweave 一時障害。生の "Upload failed"/"HTTP 502" ではなく
      //   「未保存・後で再試行」を明確に伝える。
      err.textContent = i18n_t("app.error.storage_outage");
      err.classList.remove("hidden");
    } else {
      err.textContent = i18n_t("app.toast.creation_failed", { reason: e.message });
      _appendOrphanCleanup(err, e);   // 2026-11-21: 作ったパスキーを消すよう伝えたか
      err.classList.remove("hidden");
    }
    // Phase 7.1-W hotfix (2026-06-06): 補完 createProfile した直後に createVault が失敗した場合、
    //   picker に空 profile が残らないよう rollback (= deleteProfile + clearActive)。
    if (_createdProfileIdForRollback) {
      try {
        const profMod = await import("/lib/profiles.js?v=3b8088da");
        profMod.deleteProfile(_createdProfileIdForRollback);
        console.warn("[create] rolled back failed-signup profile:", _createdProfileIdForRollback);
      } catch (rbErr) {
        console.warn("[create] rollback failed:", rbErr?.message);
      }
    }
  } finally {
    _fu.end();
    btn.disabled = false;
    btn.textContent = i18n_t("app.button.create_vault_short");
  }
});

// Recovery Secret display screen: copy / print / confirm handlers
document.getElementById("rs-confirm")?.addEventListener("change", (e) => {
  document.getElementById("rs-continue").disabled = !e.target.checked;
});
document.getElementById("rs-copy")?.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(document.getElementById("rs-box").textContent);
    toast(i18n_t("app.toast.copied"), "ok");
  } catch {
    toast(i18n_t("app.toast.clipboard_access_denied"), "err");
  }
});
document.getElementById("rs-print")?.addEventListener("click", () => {
  const code = document.getElementById("rs-box").textContent;
  if (!code) { toast(i18n_t("app.toast.no_recovery_shown"), "err"); return; }
  printEmergencyKit(code);
});

// Phase 7.5ZV: 「後で印刷する」 — user に reminder を示唆して checkbox を有効化
document.getElementById("rs-print-later")?.addEventListener("click", () => {
  toast(i18n_t("app.recovery.toast_print_later") ||
        "後で印刷を忘れずに。 紙保管が最も安全です。", "ok", 6000);
  // checkbox は手動 check のままで OK (= user の意思確認)
});

// Phase 7.5ZV/ZY: 「画像で保存」 — Recovery Secret + QR を 1 枚の PNG にして
//   モバイル: Web Share API (= Save to Photos 等の共有シート)
//   PC:      ダウンロード (= ユーザが任意の場所に保存可能)
// Phase 7.5ZY: PC でも確実に動くよう、 mobile 判定で経路を分ける。
function _isMobileLike() {
  try {
    // 1) Pointer 入力が coarse (= タッチ) なら mobile 想定
    if (window.matchMedia && window.matchMedia("(pointer: coarse)").matches) return true;
    // 2) UA-CH の mobile signal
    if (navigator.userAgentData && navigator.userAgentData.mobile) return true;
    // 3) UA 文字列 fallback
    const ua = navigator.userAgent || "";
    return /Mobi|Android|iPhone|iPad|iPod/i.test(ua);
  } catch (_) {
    return false;
  }
}

document.getElementById("rs-save-image")?.addEventListener("click", async () => {
  const code = document.getElementById("rs-box").textContent;
  if (!code) { toast(i18n_t("app.toast.no_recovery_shown"), "err"); return; }
  try {
    const pngBlob = await renderRecoveryAsPng(code);
    const file = new File([pngBlob], "arpass-recovery.png", { type: "image/png" });

    // Phase 7.5ZY: mobile かつ Web Share API + files 対応なら共有シート優先
    const mobile = _isMobileLike();
    const canShareFiles = !!(navigator.canShare && navigator.canShare({ files: [file] }));

    if (mobile && canShareFiles) {
      try {
        await navigator.share({
          files: [file],
          title: "Arpass Recovery Secret",
          text: "Arpass Recovery Secret — 安全な場所に保管してください",
        });
        toast(i18n_t("app.recovery.toast_image_shared") ||
              "保存しました。 E2E 暗号化を有効にしてください。", "ok", 6000);
        return;
      } catch (e) {
        if (e?.name === "AbortError") return; // user cancel
        console.warn("[recovery] navigator.share failed, fallback to download:", e?.message ?? e);
        // fallthrough to download
      }
    }

    // PC または share API 失敗時: 通常のダウンロード
    const url = URL.createObjectURL(pngBlob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "arpass-recovery.png";
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    toast(i18n_t("app.recovery.toast_image_downloaded") ||
          "画像をダウンロードしました。 安全な場所に保管してください。", "ok", 6000);
  } catch (e) {
    console.error("[recovery] save-image failed:", e);
    toast((i18n_t("app.recovery.toast_image_failed") || "画像保存に失敗しました") +
          ": " + (e?.message ?? e), "err");
  }
});

// Phase 7.5ZV: Recovery Secret + QR を 1 枚の PNG (= 800x1000) にレンダリング
async function renderRecoveryAsPng(code) {
  const W = 800, H = 1000;
  const canvas = document.createElement("canvas");
  canvas.width = W;
  canvas.height = H;
  const ctx = canvas.getContext("2d");

  // 背景 (dark gradient)
  const grad = ctx.createLinearGradient(0, 0, 0, H);
  grad.addColorStop(0, "#1E1B4B");
  grad.addColorStop(1, "#312E81");
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, W, H);

  // ヘッダ
  ctx.fillStyle = "#FCD34D";
  ctx.font = "700 36px ui-sans-serif, -apple-system, sans-serif";
  ctx.textAlign = "center";
  ctx.fillText("🔐 Arpass Recovery Secret", W / 2, 70);

  ctx.fillStyle = "#E0E7FF";
  ctx.font = "16px ui-sans-serif, -apple-system, sans-serif";
  ctx.fillText("(arpass.io)", W / 2, 105);

  // QR コード描画 (= existing drawQrOnCanvas を使う)
  const qrCanvas = document.createElement("canvas");
  // drawQrOnCanvas は qr.js から import
  drawQrOnCanvas(qrCanvas, code, { width: 500, margin: 24, errorCorrectionLevel: "M" });
  // 中央配置: 500x500 QR を (150, 140) に
  // 背景白
  ctx.fillStyle = "#FFFFFF";
  ctx.fillRect(140, 130, 520, 520);
  ctx.drawImage(qrCanvas, 150, 140, 500, 500);

  // テキストコード
  ctx.fillStyle = "#FCD34D";
  ctx.font = "700 24px ui-monospace, 'SF Mono', Menlo, monospace";
  ctx.textAlign = "center";
  // 長すぎる場合 折り返し (= 8 chunks of 4)
  const chunks = code.match(/.{1,12}/g) || [code];
  const startY = 700;
  chunks.forEach((chunk, i) => {
    ctx.fillText(chunk, W / 2, startY + i * 36);
  });

  // フッタ注意
  ctx.fillStyle = "#FCA5A5";
  ctx.font = "14px ui-sans-serif, -apple-system, sans-serif";
  const footerY = startY + chunks.length * 36 + 40;
  ctx.fillText("⚠ Keep this safe. Cannot be re-displayed.", W / 2, footerY);
  ctx.fillText("⚠ E2E (Advanced Data Protection) must be ON.", W / 2, footerY + 22);

  return new Promise((resolve, reject) => {
    canvas.toBlob((blob) => {
      if (blob) resolve(blob);
      else reject(new Error("Failed to encode PNG"));
    }, "image/png");
  });
}
document.getElementById("rs-continue")?.addEventListener("click", () => {
  // Securely clear the code from DOM after user confirms.
  document.getElementById("rs-box").textContent = "";
  document.getElementById("rs-qr").innerHTML = "";
  // 印刷用の紙もここで消す (時計では消さない。 _beforePrint の決まり)
  _clearPrintPages();
  // Phase 6.7-9 critical: createVault 経路でも debounce を初期化する。
  // これがないと、新規作成直後にエントリ追加 → ロックすると、scheduleSave が
  // _saveImpl 未設定で空振り → lock-btn の flushSaveDebounce も pendingVault が
  // null で何もせず → 結果としてエントリが Arweave に書き込まれず消失。
  // Yamaki さん報告 (2026-05-06): 「2 回目からはちゃんと保存される」 = unlock 経路
  // (line ~709) で初期化されるからで、createVault 経路には抜け道があった。
  initSaveFlow();
  showView("vault");
  // 素早い解錠: ドライブを作った直後なら、 この端末で一度だけ提案する (作成時に値を用意してある。 再発行の画面からは何も出ない)
  _quAfterUnlock();
});

// =====================================================================
// Emergency Kit (印刷専用、画面非表示)
//   - PDF ライブラリは使わない (Downloads / iCloud 残留リスク回避)
//   - window.print() で OS 印刷ダイアログを叩き、ユーザーが
//     「紙に印刷」または「PDF として保存 (自己責任)」を選ぶ
//   - 印刷後は DOM からクリアして RAM 滞留を最小化
// =====================================================================
function renderEmergencyKitInline(recoverySecret) {
  // QR 生成 (Recovery 文字列のみ。メタデータは入れない=スキャナで用途を曝さない)
  const qrSvg = generateQrSvg(recoverySecret);
  document.getElementById("pek-qr").innerHTML = qrSvg;
  document.getElementById("pek-rs").textContent = recoverySecret;
  document.getElementById("pek-date").textContent =
    new Date().toISOString().slice(0, 10);
  // アカウント表示用に user 情報があれば入れる (なければ空)
  let acct = "";
  try {
    const id = readClientIdentity?.();
    if (id?.email) acct = id.email;
  } catch {}
  document.getElementById("pek-account").textContent = acct || "(non-identified)";
}

function clearEmergencyKit() {
  document.body.classList.remove("pek-printing");   // 中身の無い型は印刷しない
  for (const id of ["pek-qr", "pek-rs", "pek-date", "pek-account"]) {
    const e = document.getElementById(id);
    if (e) e.textContent = "";
  }
}

// 2026-11-15: 押した処理の中で、 中身を同期で入れてすぐ印刷する (rAF を挟まない)。 時計では消さない (_beforePrint の決まり)。
function printEmergencyKit(recoverySecret) {
  if (!_beforePrint()) return;
  renderEmergencyKitInline(recoverySecret);
  document.body.classList.remove("dw-printing");
  document.body.classList.add("pek-printing");
  _printNow("recovery-kit");
}

// =====================================================================
// Unlock flow
// =====================================================================
// 2026-11-14: パスキーの画面から返事が無いまま打ち切った (vault-client の _webauthnWithDeadline、
//   code passkey_no_response)。 ブラウザの中に前の求めが残っていると、 もう一度押しても
//   「A request is already pending」で断られるので、 画面を読み込み直すボタンを出す。
function _showPasskeyNoResponse(err) {
  if (!err) return;
  err.textContent = i18n_t("app.error.passkey_no_response");
  const b = document.createElement("button");
  b.type = "button";
  b.className = "btn-outline";
  b.style.cssText = "display:block; margin-top:8px;";
  b.textContent = i18n_t("app.button.reload_page");
  b.addEventListener("click", () => { try { location.reload(); } catch (_) {} });
  err.append(b);
  err.classList.remove("hidden");
}

// 2026-11-17: パスキーを作る操作の 2 回目の認証 (PRF を受け取る get) の案内 (passkey-followup-ui.js)。
//   ブラウザが create の応答に PRF を入れないと、 続けてもう 1 回認証を求める (Windows の Chrome で iPhone の
//   QR を使うと、 QR を 2 回読む)。 前は YubiKey の経路にしか案内が無く、 ふつうの経路では何の説明もなく
//   2 回目が来ていた。 g.opts を createVault / addCredentialOnThisDevice / changePasswordUI に渡し、
//   g.end() を finally で呼ぶ。 ボタンが見えていなければ (画面が切り替わったあと)、 案内は画面の上に出る。
function _pkFollowup(btn) {
  const g = passkeyFollowupGuide({ btn, t: i18n_t });
  g.opts = { onFollowup: g.onFollowup, onFollowupDone: g.onFollowupDone };
  return g;
}

// 2 回目の認証が取り消し・失敗で終わった: パスキーは保管場所にできたが、 ドライブには入っていない。
//   保管場所から消してやり直すよう出す。 返事が無かったときは読み込み直しのボタンも出す。 該当しなければ false。
// 2026-11-21: パスキーを作ったあとで止まり、 そのパスキーをパスワードマネージャーに消すよう伝えた (または伝えられなかった)
//   ときの一言。 2 回目の認証の失敗の文には入っているので、 そのときは空。 伝えようとしていなければ (err.passkeyCleanup が無い) 空
function _orphanCleanupNote(e) {
  if (!e?.passkeyCleanup || e?.code === "passkey_followup_failed") return "";
  return passkeyCleanupText(e.passkeyCleanup, i18n_t, "new");
}
function _appendOrphanCleanup(errEl, e) {
  const note = _orphanCleanupNote(e);
  if (!note || !errEl) return;
  const d = document.createElement("div");   // 前の文 (リンクを含むことがある) はそのまま残す
  d.style.marginTop = "6px";
  d.dataset.pkCleanup = "1";
  d.textContent = note;
  errEl.append(d);
}
function _showPasskeyFollowupFailed(err, e, what = "add") {
  const text = passkeyFollowupFailedText(e, i18n_t, what);
  if (!text || !err) return false;
  err.textContent = text;
  if (e?.causeCode === "passkey_no_response") {
    const b = document.createElement("button");
    b.type = "button";
    b.className = "btn-outline";
    b.style.cssText = "display:block; margin-top:8px;";
    b.textContent = i18n_t("app.button.reload_page");
    b.addEventListener("click", () => { try { location.reload(); } catch (_) {} });
    err.append(b);
  }
  err.classList.remove("hidden");
  return true;
}

// Phase 5.3-J: 「別の Passkey で開錠する」リンクを押すと、次回 unlock
// 試行で hint をスキップしてピッカーを強制表示する。1 回限りのフラグ。
let _forcePickerNext = false;
document.getElementById("unlock-other-passkey-link")?.addEventListener("click", (e) => {
  e.preventDefault();
  _forcePickerNext = true;
  toast(i18n_t("app.toast.passkey_picker_next_unlock"), "info", 5000);
});

document.getElementById("unlock-btn").addEventListener("click", async () => {
  const isHwkey = readMeta()?.mode === "hwkey";
  const pw  = document.getElementById("unlock-pw").value;
  const err = document.getElementById("unlock-error");
  err.classList.add("hidden");
  // envelope v7 増分2: hwkey は discoverable 2 タップの共通フローに委譲する。
  //   specific get (meta.credentialId 名指し) は iPhone Safari で
  //   「資格情報が見つかりません」を出すため、 同一端末解錠も picker get を使う。
  if (isHwkey) {
    _hwkeyUnlockFlow(
      document.getElementById("unlock-btn"),
      err,
      i18n_t("app.unlock.btn_hwkey"),
    );
    return;
  }
  if (!isHwkey && !pw) return;
  const btn = document.getElementById("unlock-btn");
  btn.disabled = true;
  btn.innerHTML = `<span class="spin"></span> ${i18n_t("app.button.unlocking")}`;
  // 2026-11-22: 「開けないとき」の「マスター＋顔・指紋」は、 鍵を全部の一覧から選ぶ (「別の Passkey で開錠する」と同じ)
  const usePicker = _forcePickerNext || (_unlockIsPersonalLayout() && unlockStepModel({ step: _unlState().step }).picker);
  _forcePickerNext = false;  // 1 回使ったら戻す
  try {
    // v5 Path AB: マスターパスワード + Passkey
    // Phase 7.0w-U: 自動 retry (Passkey picker 強制 open) を廃止。
    // passkey_wrong_for_vault は実態として「パスワード入力ミス」が大半なので、
    // 自動で別 Passkey を試すよりも、ユーザーに「まずパスワード確認 (👁)」を促す
    // ほうが直感的。別 Passkey を試したい場合は明示的に
    // 「🔄 別の Passkey で開錠する」リンクをクリックしてもらう設計。
    const unlockResult = isHwkey
      ? await unlockWithHwkey({ forcePicker: usePicker })
      : await unlockWithPasswordAndPasskey(pw, { forcePicker: usePicker, masterLang: _diceLangOf("unlock-pw") });
    const { vault, latestTxId } = unlockResult;
    if (!isHwkey) state.password = pw;
    state.vault = vault;
    state.latestTxId = latestTxId;
    // 開けたら、ロックしたときに語が画面に残らないよう入力欄を空にする
    const _usedTextField = !isHwkey && _dice.inputs["unlock-pw"]?.mode === "text";
    _clearDiceMasterInput("unlock-pw");
    _clearDiceMasterInput("restore-pw");

    // outOfSync 検知 — v5 では unlock 直後の latestTxId と localStorage cache
    // の latestTxId を比較。差があれば「他端末で更新があった」サインなので
    // 警告 toast を出す。
    const cachedTxId = readMeta()?.latestTxId;
    let outOfSync = false, outOfSyncReason = null;
    if (cachedTxId && cachedTxId !== latestTxId) {
      outOfSync = true;
      outOfSyncReason = "newer_remote_tx";
      console.log(`[unlock] outOfSync detected: cached=${cachedTxId} remote=${latestTxId}`);
    }
    // 2026-07-12: refreshHeader (= /api/balance) を await しない。遅い回線では
    //   数十秒かかり、解錠済みなのに vault 画面が出ないのはこれが原因だった。
    //   失敗時は retry (利用額行が空のままにならないように)。
    refreshHeaderWithRetry();
    renderList();
    showView("vault");
    _maybeRecommendDiceMaster(_usedTextField);
    // 素早い解錠: この端末で一度だけ提案する / ON の端末で切れていたら作り直す (背景。 画面は止めない)
    if (!isHwkey) _quAfterUnlock();

    // Phase 6.7: 連続編集を bundle する debounce レイヤを初期化。
    // 30 秒の無操作で実 saveVault が走る。entry CRUD のみが scheduleSave を使い、
    // 端末追加 / Master 変更 / Recovery 再発行 等は従来通り即時 saveVault。
    initSaveFlow();

    // Phase 5.3-D: 背景でサーバ latestTxId を検証し、別端末更新があれば
    // 自動 refetch + 再 render する。即時表示は犠牲にしない (背景処理)。
    refreshFromServerLatest()
      .then((r) => {
        if (r?.refreshed) {
          state.vault = r.vault;
          state.latestTxId = r.latestTxId;
          renderList();
          refreshHeader().catch(() => {});
          const delta = (r.entriesAfter ?? 0) - (r.entriesBefore ?? 0);
          const deltaStr = delta === 0 ? ""
                         : delta > 0  ? i18n_t("app.toast.delta_added", { delta })
                         :              i18n_t("app.toast.delta_removed", { delta });
          toast(
            i18n_t("app.toast.refreshed_with_delta", { delta: deltaStr }),
            "info", 8000
          );
        }
      })
      .catch((e) => {
        // 背景処理なので失敗は静かに log のみ。ユーザー操作を阻害しない。
        console.warn("[unlock] server-latest sync check failed:", e?.message ?? e);
      });

    if (outOfSync) {
      // Different message depending on WHY we couldn't load the latest:
      // - fetch_failed: temporary, retry helps
      // - wrap_missing: permanent, need re-restore
      const msg = outOfSyncReason === "newer_remote_tx"
        ? i18n_t("app.toast.vault_updated_other_device")
        : outOfSyncReason === "fetch_failed"
          ? i18n_t("app.toast.fetch_latest_failed")
          : outOfSyncReason === "wrap_missing"
            ? i18n_t("app.toast.outofsync_unregistered")
            : i18n_t("app.toast.data_may_be_stale");
      toast(msg, "warn", 12000);
    } else {
      toast(i18n_t("app.toast.entries_loaded", { count: vault.entries?.length ?? 0 }), "ok");
    }
  } catch (e) {
    // Phase 6.8.21: WebAuthn raw エラー (NotAllowedError 等) や
    // passkey_wrong_for_vault を親切なメッセージに変換。
    // どれにも該当しない予期せぬエラーは e.message を fallback で表示。
    let friendly;
    if (e?.code === "master_wrong") {
      // #161: envelope に この Passkey 用 wrap が在った = Passkey は登録済 (正しい)。
      //   不一致要素は Master のみ。 「別の Passkey で再試行」ではなく Master 再確認を促す。
      friendly = i18n_t("app.error.unlock_master_wrong");
      _focusUnlockMaster();
    } else if (e?.code === "vault_replaced") {
      // 2026-11-21: 鍵を入れ替えたドライブを、 入れ替える前の組で開こうとし、 開ける版も無かった
      friendly = i18n_t("app.unlock.replaced_error");
    } else if (e?.code === "unlock_outer_failed_v7") {
      // envelope v7 (Master-wrap): outer 鍵が誤り — Master 取り違え、または別端末で
      //   Master を変更した後に古い Passkey を選んだ。下の「別の Passkey で開錠する」
      //   から新しい Passkey を選び、新しい Master を入力してもらう。
      // 2026-11-22: 新しい解錠の画面 (個人) にはそのボタンが無いので、 「開けないとき」を案内する文にする
      friendly = i18n_t(_unlockIsPersonalLayout() ? _dk("app.unlock2.err_outer") : "app.error.unlock_outer_failed_v7");
      _focusUnlockMaster();
    } else if (e?.code === "passkey_wrong_for_vault") {
      // Phase 7.0w-U: 自動 retry を廃止したので 1 回失敗で即この経路。
      // メッセージで「まずパスワード確認」を最優先誘導し、別 Passkey は副選択肢として残す。
      friendly = i18n_t(_unlockIsPersonalLayout() ? _dk("app.unlock2.err_combo") : "app.error.unlock_combo_mismatch");
      // パスワード入力欄を focus + 全選択して再入力しやすくする
      _focusUnlockMaster();
    } else if (e?.code === "passkey_no_response") {
      // 2026-11-14: パスキーの画面から返事が無いまま打ち切った (Android の選択画面が落ちたなど)
      _showPasskeyNoResponse(err);
      console.warn("[unlock] failed:", e?.name, e?.code, e?.message);
      return;
    } else if (e?.name === "NotAllowedError") {
      // ユーザーがキャンセル / タイムアウト / 不適合な Passkey を選択
      friendly = i18n_t("app.error.passkey_cancelled");
    } else if (e?.name === "InvalidStateError") {
      friendly = i18n_t("app.error.passkey_invalid_state");
    } else if (e?.name === "SecurityError") {
      friendly = i18n_t("app.error.passkey_security");
    } else {
      // 予期せぬエラー: i18n された汎用メッセージ + 詳細を別行で
      const detail = e?.message || String(e);
      friendly = `${i18n_t("app.error.unlock_failed")} (${detail})`;
    }
    err.textContent = friendly;
    err.classList.remove("hidden");
    console.warn("[unlock] failed:", e?.name, e?.code, e?.message);
  } finally {
    btn.disabled = false;
    _setI18nText(btn, isHwkey ? "app.unlock.btn_hwkey" : "app.unlock.btn_short");
  }
});

document.getElementById("unlock-pw").addEventListener("keydown", (e) => {
  if (e.key === "Enter") document.getElementById("unlock-btn").click();
});

// Alternate unlock: Password + Recovery (Passkey lost / device change)
// 2026-11-22: マスター + Recovery (AC) の処理。 今の「📱 Passkey が消えた →」(ビジネスなど) と、 新しい解錠の画面の
//   「マスター＋紙」の「開く」の両方から呼ぶ (Recovery の欄だけが違う)
document.getElementById("unlock-pw-rs-btn")?.addEventListener("click", () => _runUnlockAC(
  document.getElementById("unlock-pw").value,
  document.getElementById("recovery-input").value.trim(),
  document.getElementById("unlock-pw-rs-btn"),
));
async function _runUnlockAC(pw, rs, btn) {
  const err = document.getElementById("unlock-error");
  err.classList.add("hidden");
  if (!pw) { err.textContent = i18n_t("app.error.master_required"); err.classList.remove("hidden"); return; }
  if (!rs) { err.textContent = i18n_t("app.error.recovery_secret_required"); err.classList.remove("hidden"); return; }
  btn.disabled = true;
  const label = btn.textContent;
  btn.innerHTML = `<span class="spin"></span> ${i18n_t("app.button.recovering")}`;
  try {
    const { vault, latestTxId } = await unlockWithPasswordAndRecovery(pw, rs, { masterLang: _diceLangOf("unlock-pw") });
    state.password = pw;
    state.vault = vault;
    state.latestTxId = latestTxId;
    // 2026-07-12: refreshHeader (= /api/balance) を await しない。遅い回線では
    //   数十秒かかり、解錠済みなのに vault 画面が出ないのはこれが原因だった。
    //   失敗時は retry (利用額行が空のままにならないように)。
    refreshHeaderWithRetry();
    renderList();
    showView("vault");

    // Phase 7.0w-AI: Recovery 経路の unlock でも save-debounce を初期化する
    // (これが抜けていたため Recovery + Master / Recovery + Passkey で開いた
    //  ユーザーは編集バッジ非表示 + 保存不能の状態だった)
    initSaveFlow();

    // Phase 7.0w-AJ: Recovery で解錠したユーザーには Passkey 自動再登録の機会を提示 (紙で開けた = 本人確認済み)。
    // 2026-11-23 (八巻さん「進めて欲しい」): 聞き方を、 確かめの窓 (window.confirm) から開いたあとのカードに変えた
    //   (_openAfterOpenCard("acpre")。 何をするか・QR を 2 回読むこと・このあと何で開けるかを先に出す)。
    //   作り直しは、 カードの「登録し直す」でその場でドライブに書き込む (前は書き込みを後に回していて、 書き込まずに
    //   ロックする・書き込みに失敗する・タブを閉じると、 作ったパスキーがドライブに入らなかった)。
    // Phase 5.3-F / 7.0w-AJ.1: Recovery 経路は GraphQL findLatestVaultTx 由来の古い tx を返すことがあるため、
    //   サーバ side の真の latestTxId と照合して必要なら refetch する。 カードの「登録し直す」はこれを待ってから
    //   パスキーを作る (古い版にパスキーの包みを足して書くと、 楽観ロックの 409 になる)。
    const _sync = refreshFromServerLatest()
      .then((r) => {
        if (r?.refreshed) {
          state.vault = r.vault;
          state.latestTxId = r.latestTxId;
          renderList();
          refreshHeader().catch(() => {});
          toast(i18n_t("app.toast.refreshed_to_server_latest"), "info", 6000);
        }
      })
      .catch((e) => console.warn("[unlock-AC] sync check failed:", e?.message ?? e));
    _openAfterOpenCard("acpre", { master: pw, sync: _sync });
  } catch (e) {
    err.textContent = e?.code === "vault_replaced"
      ? i18n_t("app.unlock.replaced_error")   // 2026-11-21: 入れ替えたドライブを古い組で、 開ける版も無い
      : i18n_t("app.toast.recovery_failed", { reason: e.message });
    err.classList.remove("hidden");
  } finally {
    btn.disabled = false;
    btn.textContent = label;
  }
}

// Alternate unlock: Passkey + Recovery (= マスターパスワード を忘れた時の救済路、Path BC)
// 2026-11-21 (八巻さん「作って欲しい」): パスキー + Recovery で開く (解錠の画面と、 復元の画面の Deep Recovery)。
//   選んだパスキーがこのドライブ (最新の版の w.c) に入っていない (bc_passkey_not_in_drive) ・開けなかった
//   (deep_recovery_passkey_not_registered) ときは、 そう伝えて、 もう一度選ぶ画面で求める (やめるまで、 最大 6 回)。
//   やめたときのエラーの文は、 マスター + Recovery の道 (altLabelKey のボタン) も案内する。
async function _bcUnlockWithRetries(rs, { forcePicker = false, altLabelKey = "app.unlock.lost_passkey" } = {}) {
  let opts = { forcePicker };
  for (let i = 0; ; i++) {
    try {
      return await unlockWithPasskeyAndRecovery(rs, opts);
    } catch (e) {
      const notIn = e?.code === "bc_passkey_not_in_drive" || e?.code === "deep_recovery_passkey_not_registered";
      if (!notIn) throw e;
      const alt = i18n_t(altLabelKey);
      if (i >= 5 || !window.confirm(i18n_t("app.confirm.bc_passkey_not_in_drive", { alt }))) {
        const er = new Error(i18n_t("app.error.bc_passkey_not_in_drive", { alt }));
        er.code = e.code;
        er.original = e;
        throw er;
      }
      opts = { forcePicker: true };
    }
  }
}

// 2026-11-22: Recovery + この電話の顔・指紋 (BC) の処理。 今の「🔑 マスターパスワードを忘れた →」(ビジネスなど) と、
//   新しい解錠の画面の「紙＋顔・指紋」の「顔・指紋で開く」の両方から呼ぶ
document.getElementById("unlock-pk-rs-btn")?.addEventListener("click", () => _runUnlockBC(
  document.getElementById("recovery-input").value.trim(),
  document.getElementById("unlock-pk-rs-btn"),
));
async function _runUnlockBC(rs, btn) {
  const err = document.getElementById("unlock-error");
  err.classList.add("hidden");
  if (!rs) { err.textContent = i18n_t("app.error.recovery_secret_required"); err.classList.remove("hidden"); return; }
  btn.disabled = true;
  const label = btn.textContent;
  btn.innerHTML = i18n_t("app.button.recovering_progress");
  try {
    // Phase 7.2-B (α) hotfix: active profile を bootstrap (= restore-btn と同じ理由)
    try {
      const profMod = await import("/lib/profiles.js?v=3b8088da");
      if (!profMod.getActiveProfileId()) {
        const prof = profMod.createProfile({ kind: "personal" });
        profMod.setActiveProfileId(prof.id);
      }
    } catch (e) { /* non-fatal */ }

    // Phase 7.0w-AH #102 → 2026-11-21: 選んだパスキーがこのドライブに入っていなければ、 もう一度選ばせる (1 回で終わらせない)
    // 新しい解錠の画面 (個人) には「📱 Passkey が消えた →」が無いので、 「開けないとき → マスター＋Recovery の紙」を案内する
    const unlockResult = await _bcUnlockWithRetries(rs, { altLabelKey: _unlockIsPersonalLayout() ? "app.unlock2.alt_mr" : "app.unlock.lost_passkey" });
    const { vault, latestTxId } = unlockResult;
    state.password = null;
    state.vault = vault;
    state.latestTxId = latestTxId;

    // Phase 5.3-F: Recovery 経路の古い tx 問題対策 — サーバ側 latestTxId と照合
    refreshFromServerLatest()
      .then((r) => {
        if (r?.refreshed) {
          state.vault = r.vault;
          state.latestTxId = r.latestTxId;
          renderList();
          refreshHeader().catch(() => {});
          toast(i18n_t("app.toast.refreshed_to_server_latest"), "info", 6000);
        }
      })
      .catch((e) => console.warn("[unlock-BC] sync check failed:", e?.message ?? e));

    // v5 設計 §7.3: BC unlock 直後に新 マスターパスワードの設定を促す。
    // Phase 7.0w-AO: 強制ではなくユーザーの選択肢として提示。
    // 「思い出すかもしれない」「今は設定したくない」場合はキャンセル可、
    // その時点では vault データは Passkey+Recovery で開ける限定状態だが、
    // 後で Settings → Master 変更 で設定できる。
    // 2026-11-22 (八巻さん「作って」): 写しがあれば、 一覧を出したあとに「1 今のマスターを見る → 2 この電話の顔・指紋を
    //   登録し直す」のカードを出す (前の confirm の代わり)。 写しが無いときは、 今までどおり新しいマスターの案内
    const _bcCard = _bcHasMasterCopy();
    if (!_bcCard) {
      if (window.confirm(i18n_t("app.confirm.set_master_after_bc_unlock"))) await _bcSetNewMaster(rs, btn, "BC-master-reset");
      else toast(i18n_t("app.toast.master_later_in_settings"), "info", 6000);
    }

    // 2026-07-12: refreshHeader (= /api/balance) を await しない。遅い回線では
    //   数十秒かかり、解錠済みなのに vault 画面が出ないのはこれが原因だった。
    //   失敗時は retry (利用額行が空のままにならないように)。
    refreshHeaderWithRetry();
    renderList();
    showView("vault");

    // Phase 7.0w-AI: Recovery 経路の unlock でも save-debounce を初期化する
    // (これが抜けていたため Recovery + Master / Recovery + Passkey で開いた
    //  ユーザーは編集バッジ非表示 + 保存不能の状態だった)
    initSaveFlow();
    if (_bcCard) _openAfterOpenCard("bc", { rs });

  } catch (e) {
    err.textContent = i18n_t("app.error.recovery_failed_prefix") + e.message;
    err.classList.remove("hidden");
  } finally {
    btn.disabled = false;
    btn.textContent = label;
  }
}

document.getElementById("forget-link").addEventListener("click", (e) => {
  e.preventDefault();
  if (!confirm(i18n_t("app.confirm.forget_device"))) return;
  forgetClientIdentity();
  forgetPasskey();
  localStorage.removeItem("arpass_vault_meta_v1");
  location.reload();
});

// =====================================================================
// Restore on new device (password + Recovery Secret)
// =====================================================================
document.getElementById("goto-restore-link")?.addEventListener("click", (e) => {
  e.preventDefault();
  showView("restore");
});
// Phase 7.0w-W: 機種変更ユーザー向けの目立つ位置にあるリンク (create 画面上部の警告 box 内)
document.getElementById("goto-restore-link-top")?.addEventListener("click", (e) => {
  e.preventDefault();
  showView("restore");
});
document.getElementById("goto-create-link")?.addEventListener("click", (e) => {
  e.preventDefault();
  showView("create");
});

// envelope v7: パスキー + マスターパスワードでこの端末を復元 (Recovery 不要)。
//   v7 vault は user.id に outer 鍵 / appNameTag を持つため、同期パスキー / YubiKey が
//   あれば Recovery 無しで新端末解錠できる (unlockWithPasswordAndPasskey の freshDevice 分岐)。
//   実装: active profile を確保 → 既存 unlock-btn フローを再利用 (post-unlock 処理を流用)。
document.getElementById("restore-passkey-btn")?.addEventListener("click", async () => {
  const pw = document.getElementById("restore-pw").value;
  const err = document.getElementById("restore-error");
  err?.classList.add("hidden");
  if (!pw) {
    if (err) { err.textContent = i18n_t("app.error.master_required"); err.classList.remove("hidden"); }
    return;
  }
  try {
    const profMod = await import("/lib/profiles.js?v=3b8088da");
    if (!profMod.getActiveProfileId()) {
      const prof = profMod.createProfile({ kind: "personal" });
      profMod.setActiveProfileId(prof.id);
    }
  } catch (e) {
    console.warn("[restore-passkey] profile 確保失敗 (継続):", e?.message);
  }
  // unlock view に Master を渡して既存の unlock-btn ハンドラを発火。
  //   meta 不在 + userHandle が v7 → unlockWithPasswordAndPasskey の freshDevice 分岐が
  //   userHandle から outer 鍵 / appNameTag を読み、解錠 + meta 新規作成まで行う。
  document.getElementById("unlock-pw").value = pw;
  showView("unlock");
  document.getElementById("unlock-btn").click();
});

document.getElementById("restore-btn")?.addEventListener("click", async () => {
  const pw = document.getElementById("restore-pw").value;
  const rs = document.getElementById("restore-rs").value.trim();
  const err = document.getElementById("restore-error");
  err.classList.add("hidden");
  if (!pw) { err.textContent = i18n_t("app.error.master_required"); err.classList.remove("hidden"); return; }
  if (!rs) { err.textContent = i18n_t("app.error.recovery_secret_required"); err.classList.remove("hidden"); return; }
  const btn = document.getElementById("restore-btn");
  btn.disabled = true;
  btn.innerHTML = i18n_t("app.button.adding_device_progress");
  try {
    const name = document.getElementById("restore-name").value.trim()
              || _defaultPasskeyDisplayName();

    // Phase 7.2-B (α) hotfix: restore flow も unlock 前に active profile を確保。
    //   localStorage を消して別端末から復元する場合、 active profile が無いと
    //   unlock 内部の writeMeta が 'writeMeta called without active profile' で throw する。
    //   restore 時点では personal / corp の区別はまだ分からないので暫定 personal で作る。
    //   unlock 成功後に vault.mode を見て updateProfile で kind を corp/admin に re-label する。
    try {
      const profMod = await import("/lib/profiles.js?v=3b8088da");
      if (!profMod.getActiveProfileId()) {
        const prof = profMod.createProfile({ kind: "personal" });
        profMod.setActiveProfileId(prof.id);
      }
    } catch (e) { /* non-fatal、 unlock 内部で再度 throw されるので OK */ }

    // v5: 2 ステップ — まず マスターパスワード + Recovery で unlock (Path AC) し、
    //                  続いてこの端末用 Passkey を作って envelope に追加
    let unlockRes;
    try {
      unlockRes = await unlockWithPasswordAndRecovery(pw, rs, { masterLang: _diceLangOf("restore-pw") });
    } catch (e1) {
      // Phase 7.1-G.3: corp tier の vault は corp::<companyId> tag が必要。
      // legacy/free/paid/private で見つからなかったら「会社モードですか? Company ID を入力」UI で再試行。
      if (/見つかりません|not.*found/i.test(e1?.message || "")) {
        const companyId = window.prompt(
          i18n_t("app.business.prompt.company_id") ||
          "🏢 会社モードのドライブですか?\n\n会社モードならば Company ID を入力してください (admin の管理画面で確認できます、英数 ~8 文字)。\n\nキャンセル = 個人モードとして「見つからない」エラーで終了:",
          ""
        );
        if (companyId && companyId.trim()) {
          unlockRes = await unlockWithPasswordAndRecovery(pw, rs, { companyId: companyId.trim() });
        } else {
          throw e1;
        }
      } else {
        throw e1;
      }
    }
    state.password = pw;
    state.vault = unlockRes.vault;
    state.latestTxId = unlockRes.latestTxId;
    state.readOnly = false;

    // Phase 5.3-F: !!! 重要 !!!
    // unlockWithPasswordAndRecovery は GraphQL findLatestVaultTx で envelope
    // を取りに行くが、bundling lag で古い tx を返すことがある。古い envelope
    // に新 Passkey wrap を加えて save すると、新しい entries (= 別端末で追加
    // 済の vault データ) を上書き消失するリスクがある。
    // ここでは SYNC で refreshFromServerLatest を呼んでサーバ側真の latestTxId
    // を反映してから addCredentialOnThisDevice に進む。
    try {
      const r = await refreshFromServerLatest();
      if (r?.refreshed) {
        state.vault = r.vault;
        state.latestTxId = r.latestTxId;
        toast(i18n_t("app.toast.refreshed_to_server_latest_count", { count: r.entriesAfter ?? 0 }), "info", 6000);
      }
    } catch (syncErr) {
      console.warn("[restore] pre-add sync failed (continuing):", syncErr?.message ?? syncErr);
      // サーバが応答しないなら GraphQL 結果のままで進む (best-effort)
      // 楽観ロック (expectedLatestTxId) が saveVault で 409 を返してくれる
    }

    const _fu = _pkFollowup(btn);   // 2 回目の認証の案内
    try {
      // この端末で初めて = Passkey が無い → 新規作成して wrap 追加
      const addRes = await addCredentialOnThisDevice(pw, name, { quickUnlock: { label: _quLabel() }, ..._fu.opts });
      state.latestTxId = addRes.txid;
      toast(i18n_t("app.toast.device_added"), "ok");
      // 2026-11-23: マスターなし解錠が ON ならつなぎ直した知らせ。 まだ聞いていない端末には、 マスターパスワードで開いた直後と同じ申し出
      _quNewPasskeyNotice(addRes?.quickUnlock, { offer: true });
    } catch (passkeyErr) {
      // Phase 7.1-Z: 409 version_conflict なら confirm で「上書き」して retry。
      // server 側 latestVaultTxId が corrupted (= 別端末の record file txid を
      // 誤って指してる等) の救済路。Arweave に過去 vault は永続残るので
      // overwrite してもデータ消失ではない旨を文言で明示。
      if (passkeyErr?.code === "version_conflict" || passkeyErr?.status === 409) {
        const ok = confirm(
          (i18n_t("app.unlock_ac.conflict_confirm") ||
           "サーバの状態とこの端末で取得した内容が異なります。\n\n" +
           "「このデバイスの内容で上書き保存」して Passkey 登録を完了しますか?\n" +
           "(過去 vault は Arweave に永続残るので、後から取り出すことも可能です)")
        );
        if (ok) {
          try {
            const addRes2 = await addCredentialOnThisDevice(pw, name, { forceOverwrite: true, quickUnlock: { label: _quLabel() }, ..._fu.opts });
            state.latestTxId = addRes2.txid;
            toast(i18n_t("app.toast.device_added") || "✅ この端末を登録しました", "ok");
            _quNewPasskeyNotice(addRes2?.quickUnlock, { offer: true });
          } catch (retryErr) {
            console.warn("[unlock-AC] forceOverwrite retry failed:", retryErr);
            const _fuText2 = passkeyFollowupFailedText(retryErr, i18n_t, "add");
            if (_fuText2) toast(_fuText2, "warn", 20000);
            else toast((i18n_t("app.toast.unlock_ok_passkey_failed") ||
                   "ロック解除はできましたが、Passkey 登録に失敗しました: ") + (retryErr?.message || retryErr), "warn", 10000);
          }
        } else {
          toast(i18n_t("app.toast.unlock_ok_passkey_failed") ||
                "ロック解除はできましたが、Passkey 登録はキャンセルされました", "warn", 8000);
        }
      } else if (passkeyFollowupFailedText(passkeyErr, i18n_t, "add")) {
        console.warn("Passkey registration after restore failed (2 回目の認証):", passkeyErr?.causeCode);
        toast(passkeyFollowupFailedText(passkeyErr, i18n_t, "add"), "warn", 20000);
      } else {
        console.warn("Passkey registration after restore failed:", passkeyErr);
        toast(i18n_t("app.toast.unlock_ok_passkey_failed") ||
              "ロック解除はできましたが、Passkey 登録に失敗しました", "warn", 8000);
      }
    } finally {
      _fu.end();
    }
    // 2026-07-12: refreshHeader (= /api/balance) を await しない。遅い回線では
    //   数十秒かかり、解錠済みなのに vault 画面が出ないのはこれが原因だった。
    //   失敗時は retry (利用額行が空のままにならないように)。
    refreshHeaderWithRetry();
    renderList();
    showView("vault");
    // Phase 7.2-B (α) hotfix: restore-btn (= 機種追加) 経路でも save-debounce を初期化
    //   これがないとエントリ編集後の自動保存が即時 fallback (= 警告 toast 出る)
    initSaveFlow();
  } catch (e) {
    if (e?.code === "vault_replaced") {   // 2026-11-21: 入れ替えたドライブを古い組で、 開ける版も無い
      err.textContent = i18n_t("app.unlock.replaced_error");
      err.classList.remove("hidden");
    } else {
      showSaveError(err, e, i18n_t("app.error.restore_failed"));
    }
  } finally {
    btn.disabled = false;
    btn.textContent = i18n_t("app.button.add_this_device");
  }
});

// Phase 7.0w-AH #102: Deep Recovery 入口 (signup/restore view 側)
//   完全に local state を失ったが OS Keychain Passkey は残っている、かつ
//   Master Password を忘れたユーザーが Recovery + 残存 Passkey だけで救済。
//   = unlockWithPasskeyAndRecovery (credIdHash 非依存 BC unlock) を直接呼ぶ。
document.getElementById("restore-deep-recovery-btn")?.addEventListener("click", async () => {
  const rs = document.getElementById("restore-rs").value.trim();
  const err = document.getElementById("restore-error");
  err.classList.add("hidden");
  if (!rs) {
    err.textContent = i18n_t("app.error.recovery_secret_required");
    err.classList.remove("hidden");
    return;
  }
  const btn = document.getElementById("restore-deep-recovery-btn");
  btn.disabled = true;
  const label = btn.textContent;
  btn.innerHTML = i18n_t("app.button.recovering_progress");
  try {
    // 1. BC unlock — 最初から選ぶ画面 (この画面には記録が無い)。 選んだパスキーがこのドライブに入っていなければ、 もう一度選ばせる
    const unlockResult = await _bcUnlockWithRetries(rs, { forcePicker: true, altLabelKey: "app.button.add_this_device" });
    state.password = null;
    state.vault = unlockResult.vault;
    state.latestTxId = unlockResult.latestTxId;

    // 2. background sync (= 別端末で更新があれば取り込む)
    refreshFromServerLatest()
      .then((r) => {
        if (r?.refreshed) {
          state.vault = r.vault;
          state.latestTxId = r.latestTxId;
          renderList();
          refreshHeader().catch(() => {});
          toast(i18n_t("app.toast.refreshed_to_server_latest"), "info", 6000);
        }
      })
      .catch((e) => console.warn("[deep-recovery] sync check failed:", e?.message ?? e));

    // 3. 新 Master の設定を促す (= Phase 7.2-B (α): password 型 + 二重確認の inline modal)
    // 2026-11-22 (八巻さん「作って」): 写しがあれば、 一覧を出したあとに「1 今のマスターを見る → 2 この電話の顔・指紋を
    //   登録し直す」のカードを出す (前の confirm の代わり)。 写しが無いときは、 今までどおり新しいマスターの案内
    const _bcCard = _bcHasMasterCopy();
    if (!_bcCard) {
      if (window.confirm(i18n_t("app.confirm.set_master_after_bc_unlock"))) await _bcSetNewMaster(rs, btn, "deep-recovery-master-reset");
      else toast(i18n_t("app.toast.master_later_in_settings"), "info", 6000);
    }

    // 2026-07-12: refreshHeader (= /api/balance) を await しない。遅い回線では
    //   数十秒かかり、解錠済みなのに vault 画面が出ないのはこれが原因だった。
    //   失敗時は retry (利用額行が空のままにならないように)。
    refreshHeaderWithRetry();
    renderList();
    showView("vault");

    // save-debounce 初期化 (Phase 7.0w-AI 互換)
    initSaveFlow();
    if (_bcCard) _openAfterOpenCard("bc", { rs });
  } catch (e) {
    showSaveError(err, e, i18n_t("app.error.recovery_failed_prefix") + e.message);
  } finally {
    btn.disabled = false;
    btn.textContent = label;
  }
});

// =====================================================================
// Security settings (factor rotations)
// =====================================================================
// ストアで評価するリンクの出し分け（2026-12-07）。端末に合うストアだけを出す。PC は両方。
//   iPhone のアプリは https の外部リンクを OS に渡すので、App Store の評価を書く画面がそのまま開く。
//   Android は intent: で Play ストアのアプリを開く（無ければ play.google.com のページ）。
//   TWA の中では新しいタブにせず、そのまま開く（アプリが切り替わるだけで、この画面はそのまま残る）。
const RATE_PLAY_INTENT = "intent://details?id=io.arpass.twa#Intent;scheme=market;package=com.android.vending;" +
  "S.browser_fallback_url=" + encodeURIComponent("https://play.google.com/store/apps/details?id=io.arpass.twa") + ";end";
function rateStoreFor(ua = navigator.userAgent || "", touchPoints = navigator.maxTouchPoints || 0, iosApp = _inIosApp()) {
  if (iosApp || /iPhone|iPad|iPod/i.test(ua) || (/Macintosh/i.test(ua) && touchPoints > 1)) return "ios";
  if (/Android/i.test(ua)) return "android";
  return "both";
}
function renderRateLinks() {
  const store = rateStoreFor();
  const ios = document.getElementById("rate-app-store");
  const play = document.getElementById("rate-google-play");
  if (!ios || !play) return;
  ios.classList.toggle("hidden", store === "android");
  play.classList.toggle("hidden", store === "ios");
  if (store === "android") {
    play.setAttribute("href", RATE_PLAY_INTENT);
    play.removeAttribute("target");
  }
}

// 壁紙の保存（2026-12-07、八巻さん「アプリから壁紙セットとかできないんですかね？」）。
//   iPhone はどのアプリからも壁紙を設定できないので、共有シートの「画像を保存」で写真に入れるまで。
//   navigator.share はユーザー操作の直後に同期で呼ぶ必要があるので、画像は設定を開いたときに先に読んでおく。
//   Android・パソコンは arpassSaveBlob (ダウンロード)。説明は端末に合わせて出す。
const WALLPAPER_URL = "/img/wallpaper/arpass-wallpaper-phone-black.png";
const WALLPAPER_NAME = "arpass-wallpaper-phone-black.png";
let _wallpaperBlob = null;
let _wallpaperLoading = null;
function _prefetchWallpaper() {
  if (_wallpaperBlob) return Promise.resolve(_wallpaperBlob);
  if (!_wallpaperLoading) {
    _wallpaperLoading = fetch(WALLPAPER_URL)
      .then((r) => (r.ok ? r.blob() : Promise.reject(new Error("HTTP " + r.status))))
      .then((b) => { _wallpaperBlob = b; return b; })
      .finally(() => { _wallpaperLoading = null; });
  }
  return _wallpaperLoading;
}
function renderWallpaperCard() {
  const store = rateStoreFor();
  const hint = document.getElementById("wallpaper-hint");
  if (hint) {
    hint.textContent = store === "ios" ? i18n_t("app.wallpaper.hint_ios")
      : store === "android" ? i18n_t("app.wallpaper.hint_android") : "";
    hint.classList.toggle("hidden", !hint.textContent);
  }
  // iPhone のアプリの中では出さない（arpass.io 内のページは WebView の中で開き、アプリの画面と置き換わる）
  document.getElementById("wallpaper-page-link")?.classList.toggle("hidden", _inIosApp());
  _prefetchWallpaper().catch(() => {});
}
document.getElementById("wallpaper-save")?.addEventListener("click", () => {
  if (!_wallpaperBlob) {
    // まだ読めていない（通信が遅い・失敗）。読み直して、もう一度押してもらう
    toast(i18n_t("app.wallpaper.preparing"), "info", 3000);
    _prefetchWallpaper().catch(() => toast(i18n_t("app.wallpaper.err_save"), "err"));
    return;
  }
  const file = new File([_wallpaperBlob], WALLPAPER_NAME, { type: _wallpaperBlob.type || "image/png" });
  if (rateStoreFor() === "ios" && navigator.canShare && navigator.canShare({ files: [file] })) {
    navigator.share({ files: [file] }).catch((e) => {
      if (e && e.name === "AbortError") return;  // シートを閉じただけ
      toast(i18n_t("app.wallpaper.err_save"), "err");
    });
    return;
  }
  arpassSaveBlob(_wallpaperBlob, WALLPAPER_NAME);
});

function openSettings() {
  renderRateLinks();
  renderWallpaperCard();
  // Clear all inputs + errors so nothing leaks between opens.
  ["sec-pw-new", "sec-pw-new2", "sec-pw-rs", "sec-pk-pw", "sec-pk-rs", "sec-rs-pw", "sec-mp-pw"].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.value = "";
  });
  ["sec-pw-err", "sec-pk-err", "sec-rs-err", "sec-mp-err"].forEach((id) => {
    const el = document.getElementById(id);
    if (el) el.classList.add("hidden");
  });
  try { _mountDiceWordsInSettings(); } catch (e) { console.warn("[dicewords] settings:", e?.message ?? e); }
  renderDeviceList();
  renderHwkeyDeviceList();
  renderQuickUnlockSection();
  loadCorpInfo();
  renderSupportId();
  // Phase 7.4: settings はアコーディオン (<details>)。 開いたときは、 幅に関係なく全部閉じる (見出しだけが並ぶ)。
  //   2026-11-16: 前は PC (幅 769 以上) で全部開いていた。 八巻さん「PCだと設定の全メニューが最初から開いているような
  //   気がしますが、気のせい？」→「閉じた形にする」。 開くたびに全部閉じる (前に開いた項目は覚えない)。
  //   特定の項目へ飛ぶところは openSettingsAt で、 その項目だけを開いて送る。
  try {
    document.querySelectorAll("#settings-bg .settings-section").forEach((d) => { d.open = false; });
  } catch (e) { /* non-fatal */ }
  // Phase 7.2-B v2 / #101: 業務モードは Recovery 全更新 (Case B) 未対応。
  //   理由: business real_MEK = HKDF(K1, K2)、 K1 は server 管理。 K2 ごと rotate は
  //   K1 整合性を破る (= post-launch で combined rotation として実装予定)。 admin
  //   経由の K1 rotation で同等のセキュリティ効果が得られる。
  // 2026-11-20: 個人のふつうのドライブは「全部入れ替える」だけを出す (A と、 マスターを残す B は出さない)。
  //   ビジネスは A だけ (B は隠す)。 管理者・YubiKey だけのドライブは今のまま (A / B)。
  try {
    const _raOk = canReplaceAllCredentials();
    document.getElementById("sec-ra")?.classList.toggle("hidden", !_raOk);
    document.getElementById("sec-rs-classic")?.classList.toggle("hidden", _raOk);
    document.getElementById("sec-ra-err")?.classList.add("hidden");
  } catch (e) { console.warn("[openSettings] replace-all toggle failed:", e?.message); }
  try {
    const _vmode = currentVaultMode();
    const _caseB = document.querySelector('input[name="rs-case"][value="B"]');
    if (_caseB) {
      const _caseBLabel = _caseB.closest("label");
      // 2026-10-27: Case B 一時停止中は選択肢ごと隠し、停止のお知らせを出す (CASE_B_ENABLED)
      // 2026-11-20: ビジネスも隠す (A だけ。 K1 / K2 をまとめて入れ替える仕組みはあとで)
      if (_caseBLabel) _caseBLabel.style.display = (CASE_B_ENABLED && _vmode !== "business") ? "" : "none";
      document.getElementById("sec-rs-caseb-paused")?.classList.toggle("hidden", CASE_B_ENABLED);
      if (!CASE_B_ENABLED || _vmode === "business") {
        _caseB.disabled = true;
        _caseB.checked = false;
        const _caseA = document.querySelector('input[name="rs-case"][value="A"]');
        if (_caseA) _caseA.checked = true;
        if (_caseBLabel) {
          _caseBLabel.style.opacity = "0.45";
          _caseBLabel.style.cursor = "not-allowed";
          _caseBLabel.title = "業務モードでは Case B (= 全更新 / MEK rotation) は未対応。 admin の K1 配布で同等の効果。";
        }
      } else {
        _caseB.disabled = false;
        if (_caseBLabel) {
          _caseBLabel.style.opacity = "";
          _caseBLabel.style.cursor = "";
          _caseBLabel.title = "";
        }
      }
    }
  } catch (e) { console.warn("[openSettings] caseB toggle failed:", e?.message); }
  const _sbg = document.getElementById("settings-bg");
  _sbg.classList.remove("hidden");
  // 前に送った位置 (スクロール) も残さず、 いちばん上から見せる。 隠れている間 (display: none) に 0 にしても効かず、
  //   出したときに前の位置に戻るので、 出したあとで 0 にする
  try {
    _sbg.scrollTop = 0;
    const _sm = _sbg.querySelector(".modal");
    if (_sm) _sm.scrollTop = 0;
  } catch (e) { /* non-fatal */ }
  try { showAppBuildId(); } catch (e) { /* 表示のみ、失敗しても無害 */ }
}

// 設定を開いて、 1 つの項目 (<details class="settings-section">) だけを開き、 そこまで送る。
//   ほかの項目は openSettings が閉じる。 マスターの変更のすすめ (sec-pw)・素早い解錠の上限 (sec-qu) から使う。
function openSettingsAt(secId, { smooth = false } = {}) {
  openSettings();
  const sec = document.getElementById(secId);
  if (sec) { sec.open = true; sec.scrollIntoView({ behavior: smooth ? "smooth" : "auto", block: "start" }); }
}

// 設定画面に「アプリが実際に動かしている shell の版 (BUILD_ID)」を表示する。
//   controlling Service Worker に GET_BUILD_ID を postMessage で問い合わせ、
//   返ってきた BUILD_ID を表示する。 controlling SW が古く GET_BUILD_ID 未対応
//   の場合は返答が来ないので、 1.2s で「旧バージョン（要更新）」にフォールバック。
//   これでユーザーが「更新が反映されたか」を自分の目で確認できる。
function _askSwBuildId(worker, timeoutMs) {
  return new Promise((resolve) => {
    try {
      if (!worker) { resolve(null); return; }
      const ch = new MessageChannel();
      let settled = false;
      ch.port1.onmessage = (ev) => { settled = true; resolve((ev && ev.data && ev.data.buildId) || null); };
      worker.postMessage({ type: "GET_BUILD_ID" }, [ch.port2]);
      setTimeout(() => { if (!settled) resolve(null); }, timeoutMs || 1000);
    } catch { resolve(null); }
  });
}

// 実際に動いている shell の版 (BUILD_ID) を解決する。
//   1) controlling SW → 2) active SW (controller 未確立でも取れる) →
//   3) /sw.js を直接 fetch して parse。 SW が page を制御していない WKWebView
//   でも 3) で必ず版が出る (「不明（SW 未登録）」を出さない)。
async function resolveBuildId() {
  const sw = navigator.serviceWorker;
  if (sw) {
    let id = await _askSwBuildId(sw.controller, 1000);
    if (id) return id;
    try {
      const reg = await sw.getRegistration();
      id = await _askSwBuildId(reg && reg.active, 1000);
      if (id) return id;
    } catch {}
  }
  try {
    const res = await fetch("/sw.js", { cache: "no-store" });
    const txt = await res.text();
    const m = txt.match(/BUILD_ID\s*=\s*"([^"]+)"/);
    if (m) return m[1];
  } catch {}
  return null;
}

// 設定画面 / ログイン前画面の「.app-build-id」全てに版を表示する。
//   ログインできない人でも版を確認できるよう pre-auth 画面にも出す。
async function showAppBuildId() {
  const els = document.querySelectorAll(".app-build-id");
  if (!els.length) return;
  els.forEach((el) => { el.textContent = "…"; });
  const id = await resolveBuildId();
  const text = id || ((typeof i18n_t === "function" && i18n_t("app.settings.build_unknown")) || "不明");
  document.querySelectorAll(".app-build-id").forEach((el) => { el.textContent = text; });
}

// ページ表示直後 (= まだログイン前) にも版を出す。
if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", () => { try { showAppBuildId(); } catch {} });
} else {
  try { showAppBuildId(); } catch {}
}

/**
 * Settings 内の「サポート用 ID」表示を最新化する。
 * publicKeyHash は client-auth.js が localStorage `arpass_vault_meta_v5`
 * に保存しているのを直接読む。クリップボードコピー用の click handler も
 * ここで idempotent に bind する (settings 開閉ごとに上書きで OK)。
 */
function renderSupportId() {
  const display = document.getElementById("support-id-display");
  const btn = document.getElementById("support-id-copy");
  if (!display || !btn) return;
  const identity = readClientIdentity();
  const pkHash = identity?.publicKeyHash || "—";
  display.textContent = pkHash;
  // idempotent: replace any prior listener by cloning
  const fresh = btn.cloneNode(true);
  btn.parentNode.replaceChild(fresh, btn);
  fresh.addEventListener("click", async () => {
    if (!pkHash || pkHash === "—") {
      toast(i18n_t("app.toast.support_id_unavailable"), "err");
      return;
    }
    try {
      await navigator.clipboard.writeText(pkHash);
      toast(i18n_t("app.toast.support_id_copied"), "ok");
    } catch (e) {
      // fallback: select the code element so user can Cmd/Ctrl+C
      const range = document.createRange();
      range.selectNodeContents(display);
      const sel = window.getSelection();
      sel.removeAllRanges();
      sel.addRange(range);
      toast(i18n_t("app.toast.support_id_copy_manual"), "ok");
    }
  });
}

function renderDeviceList() {
  const host = document.getElementById("device-list");
  if (!host) return;
  host.innerHTML = "";
  const devices = listAuthorizedDevices();
  if (!devices.length) {
    host.innerHTML = `<div style="color:var(--muted); padding:8px 0;">${i18n_t("app.text.no_devices_yet")}</div>`;
    return;
  }
  for (const dev of devices) {
    const row = document.createElement("div");
    row.style.cssText =
      "display:flex; align-items:center; gap:10px; padding:10px 12px; border:1px solid var(--line); border-radius:6px; margin-bottom:8px;" +
      (dev.current ? " background: #FEF3C7;" : "");
    const name = escape(dev.name || "(no name)");
    const added = dev.addedAt ? new Date(dev.addedAt).toISOString().slice(0, 10) : "";
    // 2026-11-17: 印は「この端末」ではなく「今回このドライブを開くのに使ったパスキー」(currentCredIdHash)。
    //   パスキーを追加した直後は新しいパスキー、 素早い解錠で開いたあとはそれを登録したときのパスキーになるので、
    //   「(この端末)」と書くと別の端末の行に付いて見えた (八巻さん、 RDP の VM で)。 素早い解錠の一覧の「(この端末)」は
    //   本当にこのブラウザのことなので、 そちらは app.label.this_device_marker のまま。
    const marker = dev.current ? i18n_t("app.label.used_passkey_marker") : "";
    // 保管場所 (2026-11-17): 登録のときに控えた AAGUID などから。 前からある行は「不明（以前の登録）」。
    const storeLine = escape(i18n_t("app.pk_store.label", { store: describePasskeyStore(dev, i18n_t) }));
    // 「削除」はこの行のパスキーをドライブ (vault.credentials と envelope の w.b / w.c) から外すだけ。
    //   保管場所 (「パスワード」アプリ、 Google パスワードマネージャーなど) のパスキーは残る (確認文と
    //   トーストでそう伝える)。 外しても、 その端末がマスター + Recovery を知っていれば開けるし、
    //   Arweave 上の古い版も読める。 紛失・流出の本当の対処は「セキュリティ事故対応」(Recovery 再発行)。
    const removeBtn = dev.current
      ? '' // 現セッション端末は削除不可 (UI でも見せない)
      : `<button class="btn-outline" data-action="remove" data-id="${escape(dev.deviceId)}" style="padding: 6px 10px; font-size: 13px; color: #DC2626; border-color: #FCA5A5;">${i18n_t("app.button.delete_short")}</button>`;
    row.innerHTML = `
      <div style="flex: 1; min-width: 0;">
        <div style="font-weight:600; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">
          ${name}${marker}
        </div>
        <div class="device-store" style="font-size:12px; color:var(--muted);">${storeLine}</div>
        <div style="font-size:12px; color:var(--muted); font-family: ui-monospace, monospace;">
          ${escape(dev.deviceId || "—").slice(0,12)} ${added ? i18n_t("app.misc.added_prefix") + added : ""}
        </div>
      </div>
      <button class="btn-outline" data-action="rename" data-id="${escape(dev.deviceId)}" style="padding: 6px 10px; font-size: 13px;">${i18n_t("app.button.rename_short")}</button>
      ${removeBtn}
    `;
    host.appendChild(row);
  }

  host.querySelectorAll('button[data-action="rename"]').forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.dataset.id;
      const current = (listAuthorizedDevices().find((d) => d.deviceId === id) || {}).name || "";
      const next = prompt(i18n_t("app.prompt.new_device_name"), current);
      if (!next || next === current) return;
      if (await openWriteConfirm("direct", { what: i18n_t("app.write_confirm.what_device_rename") }) !== "write") return;
      btn.disabled = true;
      try {
        await renameAuthorizedDevice(id, next);
        toast(i18n_t("app.toast.device_renamed"), "ok");
        renderDeviceList();
      } catch (e) {
        toastSaveError(e, i18n_t("app.error.change_failed"));
      } finally {
        btn.disabled = false;
      }
    });
  });

  host.querySelectorAll('button[data-action="remove"]').forEach((btn) => {
    btn.addEventListener("click", async () => {
      const id = btn.dataset.id;
      const dev = listAuthorizedDevices().find((d) => d.deviceId === id);
      const name = dev?.name || "(no name)";
      // 2026-11-21: 行に credential ID があり、 このブラウザが Signal API を使えるなら、 外したあとで消すよう伝える
      const _row = (Array.isArray(currentVault()?.credentials) ? currentVault().credentials : []).find((c) => (c.credIdHash || c.id) === id);
      const _canSignal = typeof _row?.credentialId === "string" && !!_row.credentialId &&
        typeof globalThis.PublicKeyCredential?.signalUnknownCredential === "function";
      const confirmed = confirm(
        i18n_t("app.confirm.remove_device_intro", { name }) +
        i18n_t("app.confirm.remove_device_caution_intro") +
        i18n_t("app.confirm.remove_device_li_1") +
        i18n_t("app.confirm.remove_device_li_2") +
        i18n_t(_canSignal ? "app.confirm.remove_device_li_store_signal" : "app.confirm.remove_device_li_store") +
        i18n_t("app.confirm.remove_device_li_3") +
        i18n_t("app.confirm.continue_q")
      );
      if (!confirmed) return;
      if (await openWriteConfirm("direct", { what: i18n_t("app.write_confirm.what_device_remove") }) !== "write") return;
      btn.disabled = true;
      try {
        const _rm = await removeAuthorizedDevice(id);
        // 2026-11-21: 外したパスキーを消すよう伝えたときは、 そう出す (伝えられなければ、 今までどおり手で消す案内)
        if (passkeyCleanupSent(_rm?.passkeyCleanup)) toast(i18n_t("app.toast.device_deleted_signaled"), "ok", 10000);
        else toast(i18n_t("app.toast.device_deleted"), "ok");
        renderDeviceList();
        // そのパスキーを使う素早い解錠の行に「ドライブから外されています」を出す
        renderQuickUnlockSection().catch(() => {});
      } catch (e) {
        toastSaveError(e, i18n_t("app.error.delete_failed"));
      } finally {
        btn.disabled = false;
      }
    });
  });
}

// envelope v7 増分2: hwkey (YubiKey 専用) vault の登録済み YubiKey 一覧を描画。
function renderHwkeyDeviceList() {
  const host = document.getElementById("hwkey-device-list");
  if (!host) return;
  host.innerHTML = "";
  const vault = currentVault();
  const creds = Array.isArray(vault?.credentials) ? vault.credentials : [];
  if (!creds.length) {
    host.innerHTML = `<div style="color:var(--muted); padding:8px 0;">${i18n_t("app.hwkey_devices.empty")}</div>`;
    return;
  }
  creds.forEach((c, idx) => {
    const row = document.createElement("div");
    row.style.cssText =
      "display:flex; align-items:center; gap:10px; padding:10px 12px; border:1px solid var(--line); border-radius:6px; margin-bottom:8px;";
    const name = escape(c.name || `YubiKey ${idx + 1}`);
    const added = c.addedAt ? new Date(c.addedAt).toISOString().slice(0, 10) : "";
    row.innerHTML = `
      <div style="flex:1; min-width:0;">
        <div style="font-weight:600; overflow:hidden; text-overflow:ellipsis; white-space:nowrap;">🔑 ${name}</div>
        ${added ? `<div style="font-size:12px; color:var(--muted);">${i18n_t("app.misc.added_prefix")}${added}</div>` : ""}
      </div>`;
    host.appendChild(row);
  });
}

// envelope v7 増分2: 「+ YubiKey を追加」 — 既存鍵で認証 → 新鍵を登録 → 保存。
document.getElementById("hwkey-add-btn")?.addEventListener("click", async () => {
  const btn  = document.getElementById("hwkey-add-btn");
  const err  = document.getElementById("hwkey-add-error");
  const prog = document.getElementById("hwkey-add-progress");
  err.classList.add("hidden");
  // 鍵の追加はドライブ全体をその場で書き込む (書き込み待ちの変更も入る) ので、待ちがあれば先に確かめる
  if (!(await confirmWriteWithPending("app.write_confirm.what_hwkey_add"))) return;
  btn.disabled = true;
  btn.innerHTML = `<span class="spin"></span> ${i18n_t("app.hwkey_devices.adding")}`;
  try {
    await addHwkeyDevice(_defaultPasskeyDisplayName(), {
      onExistingKey: () => {
        prog.classList.remove("hidden");
        prog.textContent = i18n_t("app.hwkey_devices.touch_existing");
      },
      onNewKey: async () => {
        const ok = confirm(i18n_t("app.hwkey_devices.swap_to_new"));
        if (!ok) throw new Error("cancelled");
        prog.textContent = i18n_t("app.hwkey_devices.touch_new");
      },
      // 2 回目の確認 (PRF 取得) の前。 Android はここでもパスキー一覧を出す。
      onTouchAgain: () => {
        prog.textContent = i18n_t("app.hwkey_devices.touch_again");
      },
    });
    prog.classList.add("hidden");
    markVaultWritten(state.vault);
    renderHwkeyDeviceList();
    toast(i18n_t("app.hwkey_devices.done"), "ok");
  } catch (e) {
    prog.classList.add("hidden");
    if (e?.message !== "cancelled") {
      console.warn("[hwkey-add] failed:", e?.name, e?.message);
      showSaveError(err, e, i18n_t("app.error.failed"));
    }
  } finally {
    btn.disabled = false;
    btn.textContent = i18n_t("app.hwkey_devices.add_btn");
  }
});

// Phase 7.5Z: 端末追加コード — 既存端末 (iPhone/Mac) で表示
document.getElementById("hwkey-devadd-show-btn")?.addEventListener("click", () => {
  // active profile の meta を読む。 hwkey で unlock 済なら credentialId と
  //   appNameTag が入っている。 これを別端末 (Android) に渡せば specific get
  //   で picker bug を回避できる。
  const m = readMeta();
  if (!m || m.mode !== "hwkey" || !m.credentialId || !m.appNameTag) {
    alert(i18n_t("app.hwkey_devadd.no_meta") || "端末追加コードを表示するための情報がありません。 まずこの端末で解錠してから試してください。");
    return;
  }
  try {
    const credBytes = b64uDecode(m.credentialId);
    const code = encodeDeviceAddCode({ credentialId: credBytes, keyslotTag: m.appNameTag });
    document.getElementById("hwkey-devadd-code-text").textContent = code;
    document.getElementById("hwkey-devadd-qr").innerHTML = generateDeviceAddQrSvg(code);
    document.getElementById("hwkey-devadd-display").classList.remove("hidden");
  } catch (e) {
    console.error("[hwkey-devadd] encode failed:", e);
    alert("コード生成に失敗: " + e.message);
  }
});

document.getElementById("hwkey-devadd-copy-btn")?.addEventListener("click", async () => {
  const text = document.getElementById("hwkey-devadd-code-text")?.textContent || "";
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    toast(i18n_t("common.copied"), "ok");
  } catch (e) {
    alert("コピーできませんでした");
  }
});

// Phase 7.5Z: 端末追加コード — 新端末 (Android) で入力
document.getElementById("goto-hwkey-devadd-input")?.addEventListener("click", (e) => {
  e.preventDefault();
  const area = document.getElementById("hwkey-devadd-input-area");
  area?.classList.toggle("hidden");
});

// Phase 7.5Z-2: カメラで QR スキャン → input に流し込む
//   2026-11-16: 読み取り画面は Recovery・TOTP と同じ openQrScanForTarget を使う (カメラが無くても画像で読める・
//   キャンセルでカメラが止まる。 前はここだけ自前の AbortController で、 キャンセルしてもカメラが止まらなかった)。
document.getElementById("hwkey-devadd-scan-btn")?.addEventListener("click", () => {
  openQrScanForTarget(null, (text) => {
    // AP1. 検証 + input に流し込み
    const cleaned = (text || "").trim();
    if (!cleaned.startsWith("AP1.")) {
      toast(i18n_t("app.hwkey_devadd.scan_invalid") || "AP1-... 形式のコードではありません", "err");
      return;
    }
    const input = document.getElementById("hwkey-devadd-input-text");
    if (input) {
      input.value = cleaned;
      input.dispatchEvent(new Event("input", { bubbles: true }));
    }
    toast(i18n_t("app.hwkey_devadd.scan_ok") || "コードを読み取りました", "ok");
  });
});

document.getElementById("hwkey-devadd-input-submit")?.addEventListener("click", async () => {
  const err = document.getElementById("hwkey-devadd-input-error");
  err.classList.add("hidden");
  const text = document.getElementById("hwkey-devadd-input-text")?.value || "";
  if (!text.trim()) {
    err.textContent = i18n_t("app.hwkey_devadd.input_empty") || "コードを入力してください";
    err.classList.remove("hidden");
    return;
  }
  try {
    const { credentialId, keyslotTag } = decodeDeviceAddCode(text);
    // active profile を確保 (= writeMeta 用)
    const { createProfile, setActiveProfileId, getActiveProfileId } = await import("/lib/profiles.js?v=3b8088da");
    if (!getActiveProfileId()) {
      setActiveProfileId(createProfile({ kind: "personal" }).id);
    }
    // meta に書き込む — Android Chrome の picker bug を回避できる specific get の準備
    writeMeta({
      mode: "hwkey",
      credentialId: b64uEncode(credentialId),
      appNameTag: keyslotTag,
    });
    toast(i18n_t("app.hwkey_devadd.input_ok") || "コードを保存しました。 YubiKey で解錠します", "ok");
    // 即座に解錠 flow へ
    _hwkeyUnlockFlow(
      document.getElementById("hwkey-devadd-input-submit"),
      err,
      i18n_t("app.hwkey_devadd.input_submit") || "コード適用 → YubiKey で開く",
    );
  } catch (e) {
    console.error("[hwkey-devadd-input] failed:", e);
    err.textContent = e?.message || String(e);
    err.classList.remove("hidden");
  }
});

function closeSettings() {
  document.getElementById("settings-bg").classList.add("hidden");
  _mpHideView();   // 画面に出したマスターを消す
}
document.getElementById("settings-btn")?.addEventListener("click", openSettings);
document.getElementById("settings-close")?.addEventListener("click", closeSettings);
document.getElementById("settings-bg")?.addEventListener("click", (e) => {
  if (e.target.id === "settings-bg") closeSettings();
});

// --- Change password ---
document.getElementById("sec-pw-btn")?.addEventListener("click", async () => {
  const newPw = document.getElementById("sec-pw-new").value;
  const newPw2 = document.getElementById("sec-pw-new2").value;
  const rs = document.getElementById("sec-pw-rs").value.trim();
  const err = document.getElementById("sec-pw-err");
  err.classList.add("hidden");
  if (!newPw) { err.textContent = i18n_t("app.dice.need_confirm"); err.classList.remove("hidden"); return; }
  if (newPw !== newPw2) { err.textContent = i18n_t("app.error.passwords_dont_match_short"); err.classList.remove("hidden"); return; }
  if (!rs) { err.textContent = i18n_t("app.error.recovery_required"); err.classList.remove("hidden"); return; }
  // 2026-11-22: 変える前に、 ほかの端末では次に一度だけ Recovery の紙が要ることを伝え、 紙が手元にあるかを確かめる
  if (!(await _pwPreConfirm())) return;
  // Master の変更はドライブ全体をその場で書き込む (書き込み待ちの変更も入る) ので、待ちがあれば先に確かめる
  if (!(await confirmWriteWithPending("app.write_confirm.what_master_change"))) return;
  const btn = document.getElementById("sec-pw-btn");
  btn.disabled = true;
  btn.innerHTML = '<span class="spin"></span> ' + escape(i18n_t("app.button.changing"));
  const _fu = _pkFollowup(btn);   // 2 回目の認証の案内
  try {
    // Phase 7.0w-AT: changePasswordUI は save-debounce を経由しないので
    //   編集バッジを手動で saving → saved に遷移して視覚的に進行を伝える。
    updateSaveStatusBadge("saving");
    // 新 Passkey の表示名は通常の Passkey と同じ「ブラウザ on 機種 (MM/DD hh:mm)」形式 (ローカル時刻)
    const _cpRes = await changePasswordUI(newPw, rs, _defaultPasskeyDisplayName(), { masterLang: _dice.secPw?.lang ?? null, quickUnlock: { label: _quLabel() }, ..._fu.opts });
    state.password = newPw;
    try { _dice.secPw?.reset(); } catch {}
    _setHiddenPw(["sec-pw-new", "sec-pw-new2"], "");
    markVaultWritten(state.vault);
    updateSaveStatusBadge("saved", { txid: currentLatestTxId() });
    await refreshHeader();
    closeSettings();
    // 2026-11-13: Android の自動入力に渡す値が新しいパスキーに変わった。 初期設定カードを描き直して
    //   「📲 自動入力に登録」をもう一度押せるようにする (iPhone は changePasswordUI の中で渡し済み)
    try { _androidAutofillSetup.render(); } catch (e) { console.warn("[android-autofill] setup card:", e?.message); }
    // envelope v7 (Option A): Master 変更で この端末に新しいパスキーを作成した。
    //   共有パスキーなら新パスキーは自動同期、端末別パスキーなら他端末は Recovery
    //   で開き直す — どちらも他端末での操作が要るので必ず補足を出す。
    // 2026-11-21: この端末の古いパスキーを消すよう伝えたか (伝えられなければ手で消す案内)
    toast(
      i18n_t("app.toast.master_changed_local_only") +
      i18n_t("app.toast.master_other_devices_old") +
      "\n\n" + passkeyCleanupText(_cpRes?.passkeyCleanup, i18n_t, "old"),
      "ok", 16000
    );
    _quNewPasskeyNotice(_cpRes?.quickUnlock);   // 2026-11-23: この端末のマスターなし解錠は、 新しいパスキーにつなぎ直した
  } catch (e) {
    // 2026-11-13: 「保存中」のまま残さない (書き込めないときは、 始める前に止まるようになった)
    updateSaveStatusBadge("error", { error: e });
    if (!_showPasskeyFollowupFailed(err, e, "master")) { showSaveError(err, e, i18n_t("app.error.failed")); _appendOrphanCleanup(err, e); }
  } finally {
    _fu.end();
    btn.disabled = false;
    btn.textContent = i18n_t("app.settings.btn_pw_change");
  }
});


// =====================================================================
// 素早い解錠 (quick unlock) — 段階 2: iPhone アプリの自動入力 (設計書 §3.3, §3.6)
//   提案は、 マスターで開いた直後に、 その端末で一度だけ (既定は OFF)。 一覧と「外す」「すべて外す」は、
//   個人モードならどの端末でも出す (iPhone を無くしたとき、 別の端末から外せるように)。
// =====================================================================
function _quLabel(kind = quickUnlockStatus().kind) {
  if (kind === "native") return i18n_t("app.qu.label_ios");
  // 2026-11-13: Android のアプリ本体 (TWA) で ON にしたものは「Chrome on Android (日時)」と出て、自動入力の
  //   「Android の自動入力」と同じものか分からなかった (八巻さん)。アプリだと分かる名前にする。前の名前は変えない。
  if (_inAndroidAppShell()) return i18n_t("app.qu.label_android_app");
  return _defaultPasskeyDisplayName();
}

// Android のアプリ本体 (TWA) の中か。自動入力の登録 (vault-client の provision) と同じく、Android の UA で、
//   アプリとして開いている (display-mode が standalone / fullscreen) ときとする。起動直後なら referrer でも分かる。
function _inAndroidAppShell() {
  try {
    if (!/Android/i.test(navigator.userAgent || "")) return false;
    if (String(document.referrer || "").startsWith("android-app://io.arpass.twa")) return true;
    const mm = window.matchMedia;
    return !!mm && (mm("(display-mode: standalone)").matches || mm("(display-mode: fullscreen)").matches);
  } catch { return false; }
}

function _quOtherModalOpen() {
  return [...document.querySelectorAll(".modal-bg")].some((m) => m.id !== "qu-offer-bg" && !m.classList.contains("hidden"));
}

// 2026-11-23: 「ON にする」(設定・開いたあとのカード)。 持っている値 (マスターパスワードで開いた直後・この端末のパスキーを
//   作り直して書き込めた直後) があれば、 もう一度は聞かない (enableQuickUnlockHeld)。 無い・古いときは、 今までどおり
//   マスターパスワードとパスキーで作り直す (enableQuickUnlockWithMaster)。 マスターパスワードが無ければ code master_needed
async function _quEnableHere() {
  const h = await enableQuickUnlockHeld({ label: _quLabel() });
  if (h.ok || h.code !== "no_pending") return h;
  if (!state.password) return { ok: false, code: "master_needed" };
  return enableQuickUnlockWithMaster(state.password, { label: _quLabel() });
}

// 2026-11-23: この端末のパスキーを作り直して書き込めたあとの「マスターパスワードなしで開く」の知らせ
//   (addCredentialOnThisDevice / changePasswordUI の quickUnlock)。 つなぎ直した・外されていた・台数は、 端末で文を分けて出す
//   (unlock-have.js の quickUnlockNotice)。 OFF で値を持っただけ (held) なら何も出さない。 offer: まだ聞いていない端末には
//   マスターパスワードで開いた直後と同じ申し出を出す (端末の追加のあと)
function _quNewPasskeyNotice(q, { offer = false } = {}) {
  if (!q) return;
  if (q.action === "held") {
    if (offer && !q.offered) _quOpenOfferWhenFree(0, q.kind);
    return;
  }
  const n = quickUnlockNotice(q);
  if (n) toast(i18n_t(n.key, n.vars), n.type, n.ms);
}

async function _quAfterUnlock() {
  try {
    const r = await afterUnlockQuickUnlock({ label: _quLabel() });
    if (r.action === "offer") _quOpenOfferWhenFree(0, r.kind);
    else if (r.action === "refreshed") { /* ブラウザ: 90 日を数え直しただけ。 何も出さない */ }
    else {
      // 2026-11-23: 作り直し・外されていた・台数の知らせ。 文は端末 (ブラウザ / iPhone) と理由で分ける (unlock-have.js)
      const n = quickUnlockNotice(r);
      if (n) toast(i18n_t(n.key, n.vars), n.type, n.ms);
    }
  } catch (e) {
    console.warn("[quick-unlock] after unlock:", e?.message ?? e);
  }
}

// ほかの案内 (ダイスの言葉の勧めなど) と重ならないよう、 開いている画面が閉じてから出す。
function _quOpenOfferWhenFree(tries = 0, kind = "native") {
  if (!quickUnlockStatus().pending) return;   // 10 分たった・ロックした
  if (_quOtherModalOpen() && tries < 600) { setTimeout(() => _quOpenOfferWhenFree(tries + 1, kind), 1000); return; }
  // iPhone アプリ (native) とブラウザで文言を変える (ブラウザは「自分だけが使う端末なら」、 期限 90 日、 バックアップ。 設計書 §3.3, §4.2)
  const bg = document.getElementById("qu-offer-bg");
  if (!bg) return;
  const browser = kind === "browser";
  bg.querySelector("h2").textContent = i18n_t(browser ? "app.qu.offer_title_browser" : "app.qu.offer_title");
  bg.querySelector('[data-i18n-html="app.qu.offer_body"], [data-qu-body]').innerHTML = i18n_t(browser ? "app.qu.offer_body_browser" : "app.qu.offer_body");
  bg.querySelector('[data-i18n-html="app.qu.offer_body"], [data-qu-body]')?.setAttribute("data-qu-body", "1");
  document.getElementById("qu-offer-err")?.classList.add("hidden");
  bg.classList.remove("hidden");
}

// 解錠画面のボタン。 ブラウザはパスキー、 iPhone アプリは Face ID (Keychain)。
// 2026-11-15: JS で画面の文を決めるときは、 data-i18n にもその鍵を書く。 辞書は読み込みを待たずに画面を出す
//   (fire-and-forget) ので、 先に描くと鍵のまま (「app.qu.unlock_btn_browser」) になる。 鍵を書いておけば、 辞書を
//   読み終えたとき・言語を変えたときに applyTranslations が同じ鍵で描き直す (HTML の data-i18n の別の文に戻されもしない)。
function _setI18nText(el, key) {
  if (!el) return;
  el.setAttribute("data-i18n", key);
  el.textContent = i18n_t(key);
}

function _quRenderUnlockButton() {
  const box = document.getElementById("unlock-quick-box");
  if (!box) return;
  let kind = null;
  try { kind = readMeta()?.mode === "hwkey" ? null : quickUnlockAvailableHere(); } catch { kind = null; }
  box.classList.toggle("hidden", !kind);
  document.getElementById("unlock-quick-error")?.classList.add("hidden");
  if (kind) _setI18nText(document.getElementById("unlock-quick-btn"), kind === "native" ? "app.qu.unlock_btn_native" : "app.qu.unlock_btn_browser");
}

document.getElementById("unlock-quick-btn")?.addEventListener("click", async () => {
  const btn = document.getElementById("unlock-quick-btn");
  const err = document.getElementById("unlock-quick-error");
  err.classList.add("hidden");
  btn.disabled = true;
  const label0 = btn.textContent;
  btn.innerHTML = `<span class="spin"></span> ${i18n_t("app.button.unlocking")}`;
  try {
    const { vault, latestTxId } = await unlockWithQuick();
    state.password = null;   // マスターは打っていない (設定で ON にし直すときは、 マスターで開き直す)
    state.vault = vault;
    state.latestTxId = latestTxId;
    _clearDiceMasterInput("unlock-pw");
    refreshHeaderWithRetry();
    renderList();
    showView("vault");
    initSaveFlow();
    refreshFromServerLatest()
      .then((r) => {
        if (r?.refreshed) {
          state.vault = r.vault;
          state.latestTxId = r.latestTxId;
          renderList();
          refreshHeader().catch(() => {});
        }
      })
      .catch((e) => console.warn("[unlock-quick] server-latest sync check failed:", e?.message ?? e));
    toast(i18n_t("app.toast.entries_loaded", { count: vault.entries?.length ?? 0 }), "ok");
  } catch (e) {
    console.warn("[unlock-quick] failed:", e?.code || e?.name, e?.message);
    const code = e?.code || "";
    // どの失敗でも、 マスターで開く方法は下に残っている。 開けなくなった登録はボタンを消す。
    err.textContent = code === "qu_cancelled" ? i18n_t("app.qu.unlock_cancelled")
      : (code === "qu_not_found" || code === "qu_stale") ? i18n_t("app.qu.unlock_gone")
      : code === "qu_network" ? i18n_t("app.qu.unlock_network")
      : i18n_t("app.qu.unlock_failed");
    err.classList.remove("hidden");
    if (code === "qu_not_found" || code === "qu_stale") {
      document.getElementById("unlock-quick-btn").classList.add("hidden");
    }
    _unlState().masterShown = true;   // 2026-11-22: マスターの欄を出す (新しい画面では最初は隠している)
    _renderUnlockStep();
    _focusUnlockMaster();
  } finally {
    btn.disabled = false;
    // 辞書の読み込み前に押されたときに鍵の文字を戻さないよう、 data-i18n の鍵で描き直す
    if (btn.getAttribute("data-i18n")) _setI18nText(btn, btn.getAttribute("data-i18n")); else btn.textContent = label0;
  }
});

function _quCloseOffer() { document.getElementById("qu-offer-bg")?.classList.add("hidden"); }

function _quReasonText(r) {
  if (r?.code === "uv_required") return i18n_t("app.qu.err_uv");
  if (r?.code === "company_disabled" || r?.code === "admin_not_allowed" || r?.code === "revoked") return i18n_t("app.qu.err_company");
  if (r?.code === "master_wrong") return i18n_t("app.qu.err_master_wrong");
  return i18n_t("app.qu.err_failed", { reason: r?.code || "?" });
}

document.getElementById("qu-offer-on")?.addEventListener("click", async () => {
  const btn = document.getElementById("qu-offer-on");
  const err = document.getElementById("qu-offer-err");
  err.classList.add("hidden");
  btn.disabled = true;
  const label0 = btn.textContent;
  btn.innerHTML = '<span class="spin"></span>';
  try {
    const r = await enrollQuickUnlock({ label: _quLabel() });
    if (r.ok) {
      _quCloseOffer();
      toast(i18n_t(quickUnlockStatus().kind === "browser" ? "app.qu.toast_on_browser" : "app.qu.toast_on"), "ok", 7000);
    } else if (r.code === "limit_reached") {
      _quCloseOffer();
      toast(i18n_t("app.qu.err_limit", { limit: r.limit ?? 10 }), "err", 12000);
      openSettingsAt("sec-qu");
    } else {
      err.textContent = _quReasonText(r);
      err.classList.remove("hidden");
    }
  } finally {
    btn.disabled = false;
    btn.textContent = label0;
  }
});

document.getElementById("qu-offer-later")?.addEventListener("click", () => {
  declineQuickUnlockOffer();
  _quCloseOffer();
  toast(i18n_t("app.qu.offer_later_hint"), "info", 6000);
});

// ---------------------------------------------------------------------
// 2026-11-20: Recovery の漏れの知らせ。 GitHub Secret Scanning が公開の場所でこのドライブの Recovery を見つけると、
//   サーバーが知らせを持つ (functions/api/secret-scanning/github.js → notice.js)。 「あとで」はこのセッションの間だけ隠す。
//   案内は Case B (完全)。 Case A は MEK を変えないので、 漏れた Recovery と今のマスターで今と同じ MEK が取れ、
//   署名鍵も MEK から作るため足りない (docs/crypto-2of3.md 8.3 節、 help.reissue_warn_html)。 知らせは Case B まで
//   出し続ける (Case B で新しいアカウントになると出ない)。 知らせが出ている間は Case A を止める。
//   ビジネス (社員) のドライブ: Case B が使えず、 Case A では片付かない。 K2 から社員鍵 (w_emp) と署名鍵が作られ、
//     その署名鍵でサーバーから最新の K1 が届く (rotate-k1 は有効な社員全員に配り直す) ので、 漏れた Recovery と
//     マスターがあれば、 K1 を作り直しても新しい K1 まで取れる。 サーバーが K1 を渡さなくなるのは、 参加を取り消した
//     とき (deleteEncK1V2 → status revoked) だけ。 なので「管理者に、 参加の取り消しと招き直し・会社の鍵の作り直し
//     を頼む」と案内し、 作り直しのボタンは出さない (A は止めないが、 片付かないと注意する)。 知らせは、 招き直されて
//     新しいドライブ (新しい pkHash) になると出なくなる (取り消された古いドライブは開けない)。
//   管理者のドライブ: 中に会社の鍵 (vault.k1Current) を持つので、 会社の鍵も漏れたおそれがある。 Case B は pkHash を
//     変えるが、 会社の adminPkHash は付け替えない (functions/api/vault/migrate.js) ので、 管理者の役目が外れるおそれが
//     ある。 B へは導かず、 作り直しの前にサポートに相談するよう案内する。
// 知らせの本文の行 (この順に出す)。 案内を足すときは、 ここに i18n のキーを足す (16 言語)。
const LEAK_NOTICE_LINES = ["app.leak.why", "app.leak.history"];
const LEAK_NOTICE_LINES_BY_MODE = {
  personal: ["app.leak.case_b"],
  business: ["app.leak.business", "app.leak.business_admin"],
  admin: ["app.leak.admin"],
};
function _leakMode() {
  const m = currentVaultMode();
  return m === "business" || m === "admin" ? m : "personal";
}
// ---------------------------------------------------------------------
async function _maybeShowRecoveryLeakNotice() {
  // 続けて呼ばれたら最後の 1 回だけ描く (関数の上に数を持つ: モジュールの読み込み途中に呼ばれても大丈夫なように)
  const my = (_maybeShowRecoveryLeakNotice._n = (_maybeShowRecoveryLeakNotice._n || 0) + 1);
  let n = null;
  try { n = await recoveryLeakNoticeForSession({ timeoutMs: 6000 }); } catch (_) { n = null; }
  if (my !== _maybeShowRecoveryLeakNotice._n) return;
  _renderRecoveryLeakNotice(n);
}
function _leakNoticeDate(iso) {
  const t = Date.parse(iso || "");
  if (!Number.isFinite(t)) return "";
  try { return new Date(t).toLocaleDateString(); } catch { return String(iso).slice(0, 10); }
}
// 見つかった場所の URL は https のときだけリンクにする (ほかは文字のまま)。
function _leakNoticeUrlHtml(url) {
  if (typeof url !== "string" || !url) return escape(i18n_t("app.leak.where_unknown"));
  let href = null;
  try { const u = new URL(url); if (u.protocol === "https:") href = u.href; } catch (_) { href = null; }
  return href
    ? `<a href="${escape(href)}" target="_blank" rel="noopener noreferrer" style="color:inherit; text-decoration:underline;">${escape(url)}</a>`
    : escape(url);
}
function _leakNoticeLines() {
  const mode = _leakMode();
  // 2026-11-20: 個人のふつうのドライブは「全部入れ替える」へ (YubiKey だけのドライブは B のまま)
  const byMode = mode === "personal" && canReplaceAllCredentials() ? ["app.leak.replace_all"] : LEAK_NOTICE_LINES_BY_MODE[mode];
  return [...LEAK_NOTICE_LINES, ...byMode];
}
// 「Recovery を作り直す」: 再発行の画面を B (完全) を選んだ状態で開く (B が使えないビジネスのドライブは A のまま)。
function _openReissueForLeak() {
  openSettingsAt("sec-incident", { smooth: true });
  // 2026-11-20: 個人のふつうのドライブは「全部入れ替える」 (A / B は出ていない)
  if (canReplaceAllCredentials()) {
    try { document.getElementById("sec-ra")?.scrollIntoView({ block: "nearest" }); } catch (_) {}
    return;
  }
  const b = document.querySelector('input[name="rs-case"][value="B"]');
  if (b && !b.disabled) {
    b.checked = true;
    b.dispatchEvent(new Event("change", { bubbles: true }));
  }
}
// 知らせがあり、 個人のドライブで (B が使えるのに) A を選んでいるか (このときは A を止める)。 「あとで」で隠していても止める。
function _leakBlocksCaseA(caseChoice) {
  if (caseChoice !== "A" || !knownRecoveryLeakNotice() || _leakMode() !== "personal") return false;
  const b = document.querySelector('input[name="rs-case"][value="B"]');
  return !!b && !b.disabled;
}
// 知らせがあり、 ビジネス (社員) のドライブで A を選んでいるか (止めないが、 A では片付かないと注意する)。
function _leakWarnsBusinessCaseA(caseChoice) {
  return caseChoice === "A" && !!knownRecoveryLeakNotice() && _leakMode() === "business";
}
function _renderRecoveryLeakNotice(n) {
  const el = document.getElementById("recovery-leak-banner");
  if (!el) return;
  if (!n) { el.classList.add("hidden"); el.innerHTML = ""; return; }
  const date = _leakNoticeDate(n.detectedAt);
  el.innerHTML = `
    <div style="font-weight:700; font-size:15px; margin-bottom:6px;">${escape(i18n_t("app.leak.title"))}</div>
    <div>${escape(date ? i18n_t("app.leak.found", { date }) : i18n_t("app.leak.found_nodate"))}</div>
    <div data-leak="where" style="margin-top:4px; overflow-wrap:anywhere;">${escape(i18n_t("app.leak.where"))} ${_leakNoticeUrlHtml(n.url)}</div>
    <div data-leak="lines" style="margin-top:8px; display:grid; gap:4px;">${_leakNoticeLines().map((k) => `<div data-leak-line="${escape(k)}">${escape(i18n_t(k))}</div>`).join("")}</div>
    <div style="display:flex; gap:8px; flex-wrap:wrap; margin-top:12px;">
      ${_leakMode() === "personal" ? `<button type="button" class="btn-danger" data-action="leak-reissue" style="padding:8px 14px;">${escape(i18n_t(canReplaceAllCredentials() ? "app.leak.btn_replace_all" : "app.leak.btn_reissue"))}</button>` : ""}
      <button type="button" class="btn-outline" data-action="leak-later" style="padding:8px 14px;">${escape(i18n_t("app.leak.btn_later"))}</button>
    </div>`;
  el.classList.remove("hidden");
  el.querySelector('[data-action="leak-reissue"]')?.addEventListener("click", _openReissueForLeak);
  el.querySelector('[data-action="leak-later"]')?.addEventListener("click", () => {
    dismissRecoveryLeakNoticeForSession();
    _renderRecoveryLeakNotice(null);
  });
}

function _quDate(iso) {
  if (!iso) return "";
  try { return new Date(iso).toLocaleDateString(); } catch { return String(iso).slice(0, 10); }
}

// 素早い解錠の行が使うパスキー (2026-11-17): 「Passkey: Safari on Mac (11/16 12:51)」。 名前は「登録されている端末」の名前。
//   前の版で登録した、 ほかの端末の行は分からない (「不明（以前の登録）」)。 そのパスキーがドライブから外されていたら、
//   その素早い解錠はもう開けない (マスター + そのパスキーで開くため) ので、 赤で出す。
function _quPasskeyLine(pk) {
  const state = pk?.state === "ok" || pk?.state === "removed" ? pk.state : "unknown";
  const name = state === "removed" ? i18n_t("app.qu.passkey_removed")
    : state === "unknown" ? i18n_t("app.qu.passkey_unknown")
    : (pk.name || i18n_t("app.qu.passkey_noname"));
  return { state, text: i18n_t("app.qu.passkey_line", { name }) };
}

async function renderQuickUnlockSection() {
  const sec = document.getElementById("sec-qu");
  if (!sec) return;
  const st = quickUnlockStatus();
  if (!st.personal) { sec.classList.add("hidden"); return; }
  sec.classList.remove("hidden");
  const err = document.getElementById("qu-err");
  err.classList.add("hidden");
  // この端末の ON / OFF (素早い解錠を扱える iPhone アプリのときだけ)
  const here = document.getElementById("qu-this-device");
  if (st.supported) {
    here.classList.remove("hidden");
    const _b = st.kind === "browser";
    document.getElementById("qu-this-device-label").textContent = i18n_t(st.on && st.enrolled
      ? (_b ? "app.qu.this_device_on_browser" : "app.qu.this_device_on")
      : (_b ? "app.qu.this_device_off_browser" : "app.qu.this_device_off"));
    document.getElementById("qu-toggle-btn").textContent = i18n_t(st.on && st.enrolled ? "app.qu.btn_turn_off" : "app.qu.btn_turn_on");
  } else {
    here.classList.add("hidden");
  }
  const host = document.getElementById("qu-list");
  const allBtn = document.getElementById("qu-remove-all-btn");
  host.innerHTML = `<div style="color:var(--muted); padding:8px 0;"><span class="spin"></span></div>`;
  allBtn.classList.add("hidden");
  let r;
  try {
    r = await listQuickUnlockDevices();
  } catch (e) {
    host.innerHTML = "";
    err.textContent = i18n_t("app.qu.list_failed", { reason: e?.code || e?.message || "?" });
    err.classList.remove("hidden");
    return;
  }
  host.innerHTML = "";
  if (!r.devices.length) {
    host.innerHTML = `<div style="color:var(--muted); padding:8px 0;">${i18n_t("app.qu.list_empty")}</div>`;
    return;
  }
  for (const d of r.devices) {
    const row = document.createElement("div");
    row.style.cssText = "display:flex; align-items:center; gap:10px; padding:10px 12px; border:1px solid var(--line); border-radius:6px; margin-bottom:8px;" + (d.isThisDevice ? " background: #FEF3C7;" : "");
    const name = escape(d.label || i18n_t("app.qu.no_name"));
    const kind = i18n_t(d.kind === "browser" ? "app.qu.kind_browser" : "app.qu.kind_native");
    const used = d.lastUsedWeek ? i18n_t("app.qu.last_used", { week: _quDate(d.lastUsedWeek + "T00:00:00Z") }) : i18n_t("app.qu.never_used");
    const exp = d.expiresAt ? " · " + i18n_t("app.qu.expires", { date: _quDate(d.expiresAt) }) : "";
    const pk = _quPasskeyLine(d.passkey);
    // 名前が長くて切れても「(この端末)」は見えるように、 名前だけを「…」で切る (名前変更のボタンが増えて、 スマホでは狭いため)。
    // 名前変更 (2026-11-17): パスキー一覧の「名前変更」と同じ見た目。 結び付いたパスキーがドライブから外された行は
    //   もう開けないので、 名前は変えさせない (「外す」だけ出す)。
    const renameBtn = pk.state === "removed" ? ""
      : `<button class="btn-outline" data-action="qu-rename" data-id="${escape(d.id)}" data-label="${escape(d.label || "")}" style="padding: 6px 10px; font-size: 13px;">${i18n_t("app.button.rename_short")}</button>`;
    row.innerHTML = `
      <div style="flex:1; min-width:0;">
        <div style="font-weight:600; display:flex; min-width:0;"><span class="qu-name" style="overflow:hidden; text-overflow:ellipsis; white-space:nowrap; min-width:0;">${name}</span><span style="flex:none; white-space:nowrap;">${d.isThisDevice ? i18n_t("app.label.this_device_marker") : ""}</span></div>
        <div class="qu-passkey" data-state="${escape(pk.state)}" style="font-size:12px; color:${pk.state === "removed" ? "var(--red)" : "var(--muted)"};">${escape(pk.text)}</div>
        <div style="font-size:12px; color:var(--muted);">${escape(kind)} · ${escape(i18n_t("app.qu.added", { date: _quDate(d.createdAt) }))} · ${escape(used)}${escape(exp)}</div>
      </div>
      ${renameBtn}
      <button class="btn-outline" data-action="qu-remove" data-id="${escape(d.id)}" data-name="${name}" style="padding: 6px 10px; font-size: 13px; color: #DC2626; border-color: #FCA5A5;">${i18n_t("app.qu.btn_remove")}</button>`;
    host.appendChild(row);
  }
  allBtn.classList.toggle("hidden", r.devices.length < 2);
  host.querySelectorAll('button[data-action="qu-rename"]').forEach((b) => {
    b.addEventListener("click", async () => {
      const current = b.dataset.label || "";
      const next = prompt(i18n_t("app.qu.prompt_rename"), current);
      if (next === null) return;   // キャンセル
      const clean = next.replace(/[\r\n]+/g, " ").trim();
      if (!clean) { toast(i18n_t("app.qu.rename_empty"), "info", 6000); return; }
      if (clean === current) return;
      b.disabled = true;
      try {
        const res = await renameQuickUnlockDevice(b.dataset.id, clean);
        toast(i18n_t(res.cut ? "app.qu.toast_renamed_cut" : "app.qu.toast_renamed"), "ok", res.cut ? 7000 : 3500);
      } catch (e) {
        const key = e?.code === "qu_passkey_removed" ? "app.qu.err_rename_removed"
          : e?.code === "not_found" ? "app.qu.err_rename_gone"
          : e?.code === "qu_name_empty" ? "app.qu.rename_empty"
          : "app.qu.err_rename_failed";
        toast(i18n_t(key, { reason: e?.code || e?.message || "?" }), key === "app.qu.rename_empty" ? "info" : "err", 8000);
      }
      renderQuickUnlockSection();
    });
  });
  host.querySelectorAll('button[data-action="qu-remove"]').forEach((b) => {
    b.addEventListener("click", async () => {
      if (!confirm(i18n_t("app.qu.confirm_remove", { name: b.dataset.name || "" }))) return;
      b.disabled = true;
      try {
        await revokeQuickUnlockDevice(b.dataset.id);
        toast(i18n_t("app.qu.toast_removed"), "ok");
      } catch (e) {
        toast(i18n_t("app.qu.err_failed", { reason: e?.code || e?.message || "?" }), "err", 8000);
      }
      renderQuickUnlockSection();
    });
  });
}

document.getElementById("qu-remove-all-btn")?.addEventListener("click", async () => {
  if (!confirm(i18n_t("app.qu.confirm_remove_all"))) return;
  try {
    await revokeAllQuickUnlock();
    toast(i18n_t("app.qu.toast_removed_all"), "ok");
  } catch (e) {
    toast(i18n_t("app.qu.err_failed", { reason: e?.code || e?.message || "?" }), "err", 8000);
  }
  renderQuickUnlockSection();
});

document.getElementById("qu-toggle-btn")?.addEventListener("click", async () => {
  const btn = document.getElementById("qu-toggle-btn");
  const err = document.getElementById("qu-err");
  err.classList.add("hidden");
  const st = quickUnlockStatus();
  btn.disabled = true;
  try {
    if (st.on && st.enrolled) {
      await disableQuickUnlockHere();
      toast(i18n_t("app.qu.toast_off"), "ok");
    } else {
      const r = await _quEnableHere();
      if (r.code === "master_needed") { err.textContent = i18n_t("app.qu.err_master_needed"); err.classList.remove("hidden"); return; }
      if (r.ok) toast(i18n_t(quickUnlockStatus().kind === "browser" ? "app.qu.toast_on_browser" : "app.qu.toast_on"), "ok", 7000);
      else if (r.code === "limit_reached") { err.textContent = i18n_t("app.qu.err_limit", { limit: r.limit ?? 10 }); err.classList.remove("hidden"); }
      else { err.textContent = _quReasonText(r); err.classList.remove("hidden"); }
    }
  } catch (e) {
    err.textContent = i18n_t("app.qu.err_failed", { reason: e?.code || e?.message || "?" });
    err.classList.remove("hidden");
  } finally {
    btn.disabled = false;
  }
  renderQuickUnlockSection();
});

// 管理者: 社員の素早い解錠を許す / 止める (変えるとすぐ保存)
document.getElementById("admin-qu-allowed")?.addEventListener("change", async (ev) => {
  const el = ev.target;
  const out = document.getElementById("admin-qu-result");
  const want = !!el.checked;
  el.disabled = true;
  try {
    const r = await corpAdminSetQuickUnlockUI(want);
    if (state._corpInfo?.admin) state._corpInfo.admin.quickUnlockAllowed = r.quickUnlockAllowed;
    if (out) { out.textContent = i18n_t(r.quickUnlockAllowed ? "app.qu.admin_saved_on" : "app.qu.admin_saved_off"); out.classList.remove("hidden"); }
    _auditPushEvent({ action: "set-quick-unlock", details: { allowed: r.quickUnlockAllowed } }).catch(() => {});
  } catch (e) {
    el.checked = !want;
    if (out) { out.textContent = i18n_t("app.qu.err_failed", { reason: e?.code || e?.message || "?" }); out.classList.remove("hidden"); }
  } finally {
    el.disabled = false;
  }
});

// --- 2026-11-15: 設定の「マスターを見る・紙に残す」(設計書 7 章「マスターを QR で印刷・読み取り・ドライブ内に保存する」) ---
//   個人の通常モードは、 ドライブの中のマスターの写し (vault.encryptedMaster) をパスキー 1 回で見る (revealMasterCopy。
//   その同じ確認で、 写しが今のマスターかも見る。 古ければ出さない)。 写しが無い・古い・消したとき、 ビジネスのドライブでは、
//   今のマスターを入れて確かめる (verifyCurrentMaster。 毎回パスキーで、 セッションの最新の版を開けるかで見る)。
//   確かめたマスターは、 「ドライブにも入れる」に印があれば写しにする (書き込みは次のふだんの書き込みにまとめる)。
//   画面のマスターは「隠す」・設定を閉じる・ロック (ページを読み直す) で消す。 紙は Recovery キットとは別 (prepareMasterPaper)。
let _mpShown = null;   // 画面に出しているマスター { master, kind, lang, job, png } (隠したら null)

function _mpHideView() {
  _mpShown = null;   // 用意した紙と画像 (png) も、 ここで手放す
  try { clearMasterMemo(); } catch (_) {}   // 印刷用の紙も消す
  document.getElementById("sec-mp-view")?.classList.add("hidden");
  document.getElementById("sec-mp-rebind-box")?.classList.add("hidden");   // 2026-11-21
  document.getElementById("sec-mp-bc-note")?.classList.add("hidden");
  document.getElementById("sec-mp-rebind-err")?.classList.add("hidden");
  for (const id of ["sec-mp-words", "sec-mp-qr"]) {
    const e = document.getElementById(id);
    if (e) e.textContent = "";
  }
}

// why: 打つ欄を出す理由の文 (古い写し・読めない写し・確かめられない)。 null なら写しの有無で決める
//   extra: 理由のあとに足す文のキー (2026-11-21: パスキー + Recovery で開いたときの「マスターを変える」への案内)
function _mpRender(why = null, extra = null) {
  const copyBox = document.getElementById("sec-mp-copy");
  if (!copyBox) return;
  const st = masterCopyStatus();
  const showCopy = st.hasCopy && !why;
  copyBox.classList.toggle("hidden", !showCopy);
  document.getElementById("sec-mp-type")?.classList.toggle("hidden", showCopy);
  document.getElementById("sec-mp-keep-row")?.classList.toggle("hidden", !st.eligible);
  const keep = document.getElementById("sec-mp-keep");
  if (keep) keep.checked = st.eligible && !st.off;
  document.getElementById("sec-mp-remove-row")?.classList.toggle("hidden", !st.hasCopy);
  const whyEl = document.getElementById("sec-mp-why");
  const whyKey = why || (st.eligible && st.off ? "app.master_paper.off_note" : null);
  if (whyEl) {
    const _w = whyKey ? i18n_t(whyKey) : "";
    whyEl.textContent = _w && extra ? _w + (/[。！？]$/.test(_w) ? "" : " ") + i18n_t(extra) : _w;
    whyEl.classList.toggle("hidden", !whyKey);
  }
}

async function _mpShowView(master, lang) {
  const d = await masterForDisplay(master, lang);
  const words = document.getElementById("sec-mp-words");
  words.textContent = "";
  if (d.kind === "dice") {
    const ol = document.createElement("ol");
    ol.lang = d.lang;
    // 狭い画面 (スマホ) では 1 列、 広ければ 2 列
    ol.style.cssText = "columns: 2 150px; column-gap: 18px; padding-left: 24px; margin: 0; font-size: 17px; line-height: 1.8;";
    for (const w of d.words) {
      const li = document.createElement("li");
      li.style.breakInside = "avoid";
      li.textContent = w.word;
      if (d.lang !== "en") {
        // 英語は 1 つの塊 (inline-block) にして、 前の空白で折り返す (2 列のとき、 長い語の英語が隣の列に重なった。 2026-11-15)
        const en = document.createElement("span");
        en.lang = "en";
        en.style.cssText = "display: inline-block; font-size: 12px; color: var(--muted, #6b7280);";
        en.textContent = w.en;
        li.append(" ", en);
      }
      ol.append(li);
    }
    const cap = document.createElement("div");
    cap.className = "hint";
    cap.style.cssText = "font-size: 12px; margin-top: 4px;";
    cap.textContent = `${i18n_t("app.dice.memo_list")}: ${d.langName}`;
    words.append(ol, cap);
  } else {
    const box = document.createElement("div");
    box.style.cssText = "font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 16px; white-space: pre-wrap; word-break: break-all; padding: 8px 10px; border: 1px solid var(--line); border-radius: 6px;";
    box.textContent = d.text;
    const note = document.createElement("div");
    note.className = "hint";
    note.style.cssText = "font-size: 12px; margin-top: 4px;";
    note.textContent = i18n_t("app.dice.memo_text_note");
    words.append(box, note);
  }
  const qr = document.getElementById("sec-mp-qr");
  qr.textContent = "";
  const qrText = await masterQrText(master);
  try { qr.innerHTML = _makeMasterQrSvg(qrText); }   // qr.js (qrcode-generator) が作った SVG だけ
  catch (e) { console.warn("[master-paper] QR:", e?.message || e); }
  // 紙と画像は前もって用意し、 押した処理の中ですぐ印刷する・渡す (_beforePrint の決まり。 iPhone の共有シートも、
  //   押してから時間がたつと開けない)
  const lang2 = d.kind === "dice" ? d.lang : null;
  const job = await prepareMasterPaper({ master, lang: lang2, tr: i18n_t, makeQrSvg: _makeMasterQrSvg, print: _printMasterMemoNow });
  const png = await _renderMasterPng(d, qrText).catch((e) => { console.warn("[master-paper] image:", e?.message || e); return null; });
  _mpShown = { master, kind: d.kind, lang: lang2, job, png };
  // iPhone のアプリ (WKWebView) では window.print() が何もしない (2026-11-15 シミュレーターで確認)。
  //   印刷ボタンを出さず、 Safari / PC で印刷するか、 QR を別の端末で読むよう伝える
  //   2026-11-16: only for app builds without the native print handler; newer builds print through it (_printNow).
  const noPrint = _iosAppCantPrint();
  document.getElementById("sec-mp-print")?.classList.toggle("hidden", noPrint);
  document.getElementById("sec-mp-noprint")?.classList.toggle("hidden", !noPrint);
  document.getElementById("sec-mp-view")?.classList.remove("hidden");
}

function _mpShowErr(err, e) {
  if (e?.code === "passkey_no_response") { _showPasskeyNoResponse(err); return; }
  err.textContent = e?.name === "NotAllowedError"
    ? i18n_t("app.error.passkey_cancelled")
    : i18n_t("app.master_paper.err_failed", { reason: e?.code || e?.message || String(e) });
  err.classList.remove("hidden");
}

// 写しがあるとき: パスキー 1 回で見る
document.getElementById("sec-mp-show")?.addEventListener("click", async () => {
  const err = document.getElementById("sec-mp-err");
  const btn = document.getElementById("sec-mp-show");
  err.classList.add("hidden");
  _mpHideView();
  const label = btn.textContent;
  btn.disabled = true;
  btn.innerHTML = `<span class="spin"></span> ${i18n_t("app.master_paper.checking")}`;
  try {
    const r = await revealMasterCopy();
    if (r.ok) {
      await _mpShowView(r.master, r.lang);
      // 2026-11-21: パスキー + Recovery で確かめた (この端末のパスキーに、 今のマスターと組む鍵が無い) ときは、 登録し直す道を出す
      document.getElementById("sec-mp-rebind-box")?.classList.toggle("hidden", r.via !== "recovery");
      return;
    }
    const whyKey = {
      stale: "app.master_paper.stale",
      copy_unreadable: "app.master_paper.unreadable",
      passkey_not_enrolled: "app.master_paper.not_enrolled",
      history: "app.master_paper.history",
    }[r.code];
    // パスキー + Recovery で開いていて写しが古いとき: 今のマスターが分からなければ「マスターを変える」へ
    if (whyKey) { _mpRender(whyKey, r.code === "stale" && r.via === "recovery" ? "app.master_paper.stale_bc" : null); return; }
    if (r.code === "no_copy" || r.code === "not_eligible") { _mpRender(); return; }
    err.textContent = i18n_t("app.master_paper.err_failed", { reason: r.code || "?" });
    err.classList.remove("hidden");
  } catch (e) {
    _mpShowErr(err, e);
  } finally {
    btn.disabled = false;
    btn.textContent = label;
  }
});

// 写しが無い・古い・消したとき: 今のマスターを入れて確かめる。 印があればドライブにも入れる
document.getElementById("sec-mp-btn")?.addEventListener("click", async () => {
  const err = document.getElementById("sec-mp-err");
  const btn = document.getElementById("sec-mp-btn");
  const pw = document.getElementById("sec-mp-pw")?.value || "";
  err.classList.add("hidden");
  _mpHideView();
  if (!pw) { err.textContent = i18n_t("app.master_paper.err_empty"); err.classList.remove("hidden"); return; }
  const label = btn.textContent;
  btn.disabled = true;
  btn.innerHTML = `<span class="spin"></span> ${i18n_t("app.master_paper.checking")}`;
  try {
    const r = await verifyCurrentMaster(pw);
    if (!r.ok) {
      err.textContent = (r.code === "master_wrong" || r.code === "stale")
        ? i18n_t("app.master_paper.err_wrong")
        : i18n_t("app.master_paper.err_failed", { reason: r.code || "?" });
      err.classList.remove("hidden");
      if (r.code === "master_wrong" || r.code === "stale") _dice.inputs["sec-mp-pw"]?.focus();
      return;
    }
    const lang = _diceLangOf("sec-mp-pw") ?? _dice.inputs["sec-mp-pw"]?.diceLang ?? null;
    const st = masterCopyStatus();
    if (st.eligible && document.getElementById("sec-mp-keep")?.checked) {
      await setMasterCopyNow(pw, lang, state.vault);
      scheduleSave(state.vault);   // 編集バッジ → 未保存 (次の書き込みにまとめる)
      toast(i18n_t("app.master_paper.stored_toast"), "ok", 6000);
    }
    _clearDiceMasterInput("sec-mp-pw");   // 欄からマスターを消す (画面には下に出す)
    _mpRender();
    await _mpShowView(pw, lang);
  } catch (e) {
    _mpShowErr(err, e);
  } finally {
    btn.disabled = false;
    btn.textContent = label;
  }
});

document.getElementById("sec-mp-print")?.addEventListener("click", () => {
  if (!_mpShown?.job) return;
  if (!_beforePrint()) return;
  try {
    _mpShown.job.print();   // 同期 (押した処理の中で印刷する)
  } catch (e) {
    _mpShowErr(document.getElementById("sec-mp-err"), e);
  }
});
document.getElementById("sec-mp-hide")?.addEventListener("click", () => _mpHideView());

// 2026-11-21 (八巻さん「作って」): パスキー + Recovery で開き、 写しで今のマスターを見たあと、 そのマスターでこの端末のパスキーを
//   登録し直す (マスターは変えない = ほかの端末に響かない)。 書き込みは「この端末で Passkey を追加」と同じ (addCredentialOnThisDevice)。
document.getElementById("sec-mp-rebind")?.addEventListener("click", async () => {
  const master = _mpShown?.master;
  const err = document.getElementById("sec-mp-rebind-err");
  const btn = document.getElementById("sec-mp-rebind");
  if (!master || !btn) return;
  err?.classList.add("hidden");
  if (!(await confirmWriteWithPending("app.write_confirm.what_passkey_add"))) return;
  btn.disabled = true;
  btn.innerHTML = '<span class="spin"></span> ' + escape(i18n_t("app.settings.pk_adding"));
  const _fu = _pkFollowup(btn);   // 2 回目の認証の案内
  try {
    updateSaveStatusBadge("saving");
    const _rb = await addCredentialOnThisDevice(master, _defaultPasskeyDisplayName(), { quickUnlock: { label: _quLabel() }, ..._fu.opts });
    markVaultWritten(state.vault);
    updateSaveStatusBadge("saved", { txid: _rb?.txid ?? currentLatestTxId() });
    state.password = master;   // 今のマスターと分かった (素早い解錠を ON にするときなどに使う)
    _quNewPasskeyNotice(_rb?.quickUnlock);   // 2026-11-23: マスターなし解錠が ON なら、 新しいパスキーにつなぎ直した
    document.getElementById("sec-mp-rebind-box")?.classList.add("hidden");
    try { renderDeviceList(); } catch (_) {}
    try { _androidAutofillSetup.render(); } catch (e) { console.warn("[android-autofill] setup card:", e?.message); }
    refreshHeader().catch(() => {});
    toast(i18n_t("app.master_paper.rebind_done"), "ok", 8000);
  } catch (e) {
    updateSaveStatusBadge("error", { error: e });
    if (err && !_showPasskeyFollowupFailed(err, e, "add")) { showSaveError(err, e, i18n_t("app.error.failed")); _appendOrphanCleanup(err, e); }
  } finally {
    _fu.end();
    btn.disabled = false;
    btn.textContent = i18n_t("app.master_paper.btn_rebind");
  }
});

// 2026-11-21 → 2026-11-22: パスキー + Recovery で開いた直後、 ドライブにマスターの写しがあるか (あれば案内のカードを出す)
function _bcHasMasterCopy() {
  try { return !!masterCopyStatus().hasCopy; } catch (_) { return false; }
}
// ---------------------------------------------------------------------
// 2026-11-22 (八巻さん「作って」): 開いたあとの案内のカード (after-open-bg)
//   "acpre": マスター＋紙で開いた直後 (2026-11-23)。 この端末のパスキーを作り直すかを聞く (何をするか・QR を 2 回読むこと・
//         このあと何で開けるか)。 「登録し直す」でその場でドライブに書き込み、 書き込めたら "ac" に替える。
//   "ac": マスター＋紙で開き、 この端末のパスキーを作ったあと。 知らせ + マスターなしの申し出 (対象外・ON 済みなら出さない)。
//         ON だったときは、 新しいパスキーにつなぎ直したことをカードの中に出す。
//   "bc": 紙＋顔・指紋で開いたあと (写しがあるとき)。 1 今のマスターを見る (revealMasterCopy) → 2 この電話の顔・指紋を
//         登録し直す (sec-mp-rebind と同じ addCredentialOnThisDevice) → マスターなしの申し出。 写しが無い・古いときは
//         「新しいマスターを決める」(_bcSetNewMaster)。 「あとで」なら、 次に開くときも Recovery の紙が要る。
// ---------------------------------------------------------------------
var _afterS = null;   // { kind, rs, master, lang, rebound, sync, writeFailed }。 カードを閉じたら消す (マスターを持ち続けない)
function _afterQuOffered() {
  try { const st = quickUnlockStatus(); return !!(st.supported && st.personal && !st.on); } catch (_) { return false; }
}
function _afterSetStep(n, state) { const el = document.getElementById("after-bc-step" + n); if (el) el.dataset.state = state; }
function _afterRenderFoot() {
  const k = _afterS?.kind;
  // 「あとで」(次も紙が要る) は、 まだ登録し直していないとき。 書き込めなかったときは「中身を見る」だけ (文はエラーの欄)
  const bcOpen = (k === "bc" && !_afterS.rebound) || (k === "acpre" && !_afterS.writeFailed);
  _unlockShow("after-open-later", bcOpen);
  _unlockShow("after-open-later-note", bcOpen);
  _unlockShow("after-open-close", !bcOpen);
}
function _openAfterOpenCard(kind, { rs = null, master = null, sync = null } = {}) {
  const bg = document.getElementById("after-open-bg");
  if (!bg) return;
  _afterS = { kind, rs, master, lang: null, rebound: false, sync, writeFailed: false };
  _applyDeviceWording(bg);
  _unlockShow("after-acpre-box", kind === "acpre");
  const go = document.getElementById("after-acpre-go");
  if (go) { go.disabled = false; go.classList.remove("hidden"); _setI18nText(go, "app.after_open.bc_s2_btn"); }
  _unlockShow("after-ac-qu-note", false);
  _unlockShow("after-ac-box", kind === "ac");
  _unlockShow("after-bc-box", kind === "bc");
  const m = document.getElementById("after-bc-master");
  if (m) { m.textContent = ""; m.classList.add("hidden"); }
  const show = document.getElementById("after-bc-show");
  if (show) { show.disabled = false; show.classList.remove("hidden"); }
  const rb = document.getElementById("after-bc-rebind");
  if (rb) { rb.disabled = true; rb.classList.remove("hidden"); }
  _setI18nText(document.getElementById("after-bc-s2-desc"), "app.after_open.bc_s2_desc");
  _afterSetStep(1, "current"); _afterSetStep(2, "");
  for (const id of ["after-bc-stale", "after-bc-err", "after-qu-err", "after-acpre-err"]) _unlockShow(id, false);
  _unlockShow("after-qu-box", kind === "ac" && _afterQuOffered());
  _afterRenderFoot();
  bg.classList.remove("hidden");
}
function _closeAfterOpenCard() {
  const m = document.getElementById("after-bc-master");
  if (m) m.textContent = "";   // 画面からマスターを消す
  _afterS = null;
  document.getElementById("after-open-bg")?.classList.add("hidden");
}
async function _afterShowMaster(master, lang) {
  const box = document.getElementById("after-bc-master");
  if (!box) return;
  box.textContent = "";
  const d = await masterForDisplay(master, lang);
  if (d.kind === "dice") {
    const ol = document.createElement("ol");
    ol.lang = d.lang;
    for (const w of d.words) {
      const li = document.createElement("li");
      li.textContent = w.word;
      if (d.lang !== "en") {
        const en = document.createElement("span");
        en.lang = "en";
        en.style.cssText = "display:inline-block; font-size:12px; color:var(--muted);";
        en.textContent = " " + w.en;
        li.append(en);
      }
      ol.append(li);
    }
    box.append(ol);
  } else {
    box.style.fontFamily = "ui-monospace, SFMono-Regular, Menlo, monospace";
    box.textContent = d.text;
  }
  box.classList.remove("hidden");
}
// 2026-11-23: "acpre" の「登録し直す」。 この端末のパスキーを作り、 その場でドライブに書き込む。 書き込めたら、 マスターなし
//   解錠が ON なら新しいパスキーにつなぎ直し (認証は増やさない)、 OFF なら値を持つ (申し出の「ON にする」で、 もう一度は聞かない)。
//   書き込めなかったら、 そう伝えて書き込み待ちにする (上の印から書き込める)。 マスターなし解錠には触らない。
document.getElementById("after-acpre-go")?.addEventListener("click", async () => {
  const s = _afterS;
  const btn = document.getElementById("after-acpre-go");
  const err = document.getElementById("after-acpre-err");
  if (!s || s.kind !== "acpre" || !s.master || !btn || !err) return;
  err.classList.add("hidden");
  btn.disabled = true;
  document.getElementById("after-open-later")?.setAttribute("disabled", "");
  btn.innerHTML = '<span class="spin"></span> ' + escape(i18n_t("app.settings.pk_adding"));
  const _fu = _pkFollowup(btn);   // 2 回目の認証の案内 (カードのボタンの下に出す)
  let ok = false;
  try {
    try { await s.sync; } catch (_) {}
    const r = await addCredentialOnThisDevice(s.master, _defaultPasskeyDisplayName(), { quickUnlock: { label: _quLabel() }, ..._fu.opts });
    ok = true;
    if (r?.txid) state.latestTxId = r.txid;
    markVaultWritten(state.vault);
    updateSaveStatusBadge("saved", { txid: r?.txid ?? currentLatestTxId() });
    try { renderDeviceList(); } catch (_) {}
    try { _androidAutofillSetup.render(); } catch (e) { console.warn("[android-autofill] setup card:", e?.message); }
    refreshHeader().catch(() => {});
    if (_afterS === s) _afterAcDone(r?.quickUnlock);
    else {   // カードが閉じられていたら知らせで
      toast(i18n_t(_dk("app.after_open.ac_done_toast")), "ok", 7000);
      _quNewPasskeyNotice(r?.quickUnlock);
    }
  } catch (e) {
    console.warn("[unlock-AC] passkey add after recovery failed:", e?.code || e?.message || e);
    err.textContent = "";
    if (e?.passkeyCreated) {
      // パスキーは作ったが、 書き込めなかった。 書き込み待ちにする (新しいパスキーの包みはセッションの中にある)
      scheduleSave(state.vault);
      s.writeFailed = true;
      btn.classList.add("hidden");
      const lead = document.createElement("div");
      lead.textContent = i18n_t(_dk("app.after_open.acpre_write_failed"));
      const why = document.createElement("div");
      why.style.marginTop = "6px";
      showSaveError(why, e, i18n_t("app.error.failed"));
      err.append(lead, why);
      err.classList.remove("hidden");
      _afterRenderFoot();
    } else if (!_showPasskeyFollowupFailed(err, e, "add")) {
      // PRF 非対応端末なら OS 更新を促す案内。 それ以外は今までの文
      err.textContent = (e?.code === "prf_unsupported" || /PRF extension required/i.test(e?.message || ""))
        ? i18n_t("app.error.prf_unsupported")
        : i18n_t("app.toast.unlock_ok_passkey_failed");
      _appendOrphanCleanup(err, e);
      err.classList.remove("hidden");
    }
  } finally {
    _fu.end();
    document.getElementById("after-open-later")?.removeAttribute("disabled");
    if (!ok && !s.writeFailed) { btn.disabled = false; _setI18nText(btn, "app.after_open.bc_s2_btn"); }
  }
});
// 書き込めたあと: 「登録し直しました」に替え、 マスターなし解錠の知らせ (つなぎ直した など) か申し出を出す
function _afterAcDone(q) {
  if (!_afterS) return;
  _afterS.kind = "ac";
  _afterS.master = null;   // カードはもうマスターパスワードを使わない
  _unlockShow("after-acpre-box", false);
  _unlockShow("after-ac-box", true);
  const note = document.getElementById("after-ac-qu-note");
  const n = q && q.action !== "held" ? quickUnlockNotice(q) : null;
  if (note) {
    if (n && n.vars) note.textContent = i18n_t(n.key, n.vars);
    else if (n) _setI18nText(note, n.key);
    note.classList.toggle("hidden", !n);
  }
  _unlockShow("after-qu-box", _afterQuOffered());
  _afterRenderFoot();
}
document.getElementById("after-bc-show")?.addEventListener("click", async () => {
  if (!_afterS) return;
  const btn = document.getElementById("after-bc-show");
  const err = document.getElementById("after-bc-err");
  err.classList.add("hidden");
  btn.disabled = true;
  btn.innerHTML = `<span class="spin"></span> ${escape(i18n_t("app.master_paper.checking"))}`;
  try {
    const r = await revealMasterCopy();
    if (r.ok) {
      _afterS.master = r.master; _afterS.lang = r.lang;
      await _afterShowMaster(r.master, r.lang);
      btn.classList.add("hidden");
      _afterSetStep(1, "done");
      if (r.via === "recovery") {
        _afterSetStep(2, "current");
        document.getElementById("after-bc-rebind").disabled = false;
      } else {
        // この端末のパスキーは今のマスターと組める (マスターは変わっていなかった)。 登録し直しは要らない
        _setI18nText(document.getElementById("after-bc-s2-desc"), _dk("app.after_open.bc_s2_not_needed"));
        document.getElementById("after-bc-rebind").classList.add("hidden");
        _afterSetStep(2, "done");
        state.password = r.master;
        _afterS.rebound = true;
        _unlockShow("after-qu-box", _afterQuOffered());
        _afterRenderFoot();
      }
      return;
    }
    if (["stale", "no_copy", "copy_unreadable", "not_eligible"].includes(r.code)) {
      _unlockShow("after-bc-stale", true);
      return;
    }
    err.textContent = i18n_t("app.master_paper.err_failed", { reason: r.code || "?" });
    err.classList.remove("hidden");
  } catch (e) {
    _mpShowErr(err, e);
  } finally {
    btn.disabled = false;
    _setI18nText(btn, "app.after_open.bc_s1_btn");
  }
});
document.getElementById("after-bc-rebind")?.addEventListener("click", async () => {
  const master = _afterS?.master;
  const btn = document.getElementById("after-bc-rebind");
  const err = document.getElementById("after-bc-err");
  if (!master || !btn) return;
  err.classList.add("hidden");
  btn.disabled = true;
  btn.innerHTML = '<span class="spin"></span> ' + escape(i18n_t("app.settings.pk_adding"));
  const _fu = _pkFollowup(btn);   // 2 回目の認証の案内
  try {
    updateSaveStatusBadge("saving");
    const _rb = await addCredentialOnThisDevice(master, _defaultPasskeyDisplayName(), { quickUnlock: { label: _quLabel() }, ..._fu.opts });
    markVaultWritten(state.vault);
    updateSaveStatusBadge("saved", { txid: _rb?.txid ?? currentLatestTxId() });
    state.password = master;   // 今のマスターと分かった (マスターなしを ON にするときに使う)
    _quNewPasskeyNotice(_rb?.quickUnlock);   // 2026-11-23: ON ならつなぎ直した知らせ (OFF なら下の申し出が値を使う)
    _afterS.rebound = true;
    btn.classList.add("hidden");
    _setI18nText(document.getElementById("after-bc-s2-desc"), _dk("app.after_open.bc_s2_done"));
    _afterSetStep(2, "done");
    try { renderDeviceList(); } catch (_) {}
    try { _androidAutofillSetup.render(); } catch (e) { console.warn("[android-autofill] setup card:", e?.message); }
    refreshHeader().catch(() => {});
    _unlockShow("after-qu-box", _afterQuOffered());
    _afterRenderFoot();
  } catch (e) {
    updateSaveStatusBadge("error", { error: e });
    if (!_showPasskeyFollowupFailed(err, e, "add")) { showSaveError(err, e, i18n_t("app.error.failed")); _appendOrphanCleanup(err, e); }
    btn.disabled = false;
  } finally {
    _fu.end();
    if (!_afterS?.rebound) _setI18nText(btn, "app.after_open.bc_s2_btn");
  }
});
document.getElementById("after-bc-newmaster")?.addEventListener("click", async () => {
  const rs = _afterS?.rs;
  _closeAfterOpenCard();
  if (rs) await _bcSetNewMaster(rs, document.getElementById("after-bc-newmaster"), "BC-master-reset-card");
  else openSettingsAt("sec-pw");
});
document.getElementById("after-qu-on")?.addEventListener("click", async () => {
  const btn = document.getElementById("after-qu-on");
  const err = document.getElementById("after-qu-err");
  err.classList.add("hidden");
  btn.disabled = true;
  btn.innerHTML = '<span class="spin"></span>';
  try {
    // 2026-11-23: パスキーを作り直した直後の値があれば、 もう一度は聞かない (_quEnableHere)
    const r = await _quEnableHere();
    if (r.code === "master_needed") { err.textContent = i18n_t("app.qu.err_master_needed"); err.classList.remove("hidden"); return; }
    if (r.ok) {
      _unlockShow("after-qu-box", false);
      toast(i18n_t(quickUnlockStatus().kind === "browser" ? "app.qu.toast_on_browser" : "app.qu.toast_on"), "ok", 7000);
    } else if (r.code === "limit_reached") { err.textContent = i18n_t("app.qu.err_limit", { limit: r.limit ?? 10 }); err.classList.remove("hidden"); }
    else { err.textContent = _quReasonText(r); err.classList.remove("hidden"); }
  } catch (e) {
    err.textContent = i18n_t("app.qu.err_failed", { reason: e?.code || e?.message || "?" });
    err.classList.remove("hidden");
  } finally {
    btn.disabled = false;
    _setI18nText(btn, "app.after_open.qu_on");
  }
});
document.getElementById("after-qu-later")?.addEventListener("click", () => _unlockShow("after-qu-box", false));
document.getElementById("after-open-later")?.addEventListener("click", () => {
  _closeAfterOpenCard();
  toast(i18n_t("app.after_open.bc_later_note"), "info", 7000);
});
document.getElementById("after-open-close")?.addEventListener("click", () => _closeAfterOpenCard());

// ---------------------------------------------------------------------
// 2026-11-22 (八巻さん「作って」): マスターを変える前の確かめ。 ほかの端末では、 次に開くときに一度だけ Recovery の紙が要る。
//   端末の一覧から、 この端末以外の行を並べる。 保管場所 (AAGUID) がこの端末と同じ (分かる名前の) 行は「同じパスワード
//   マネージャーで同期していれば、 そのまま使えます」、 違う (どちらも分かる) 行は「次に開くとき、 紙が要ります」、
//   分からない行は言い切らない。 「Recovery の紙が手元にある」に印を付けるまで「マスターを変える」は押せない。
// ---------------------------------------------------------------------
function _pwPreRows() {
  const devs = listAuthorizedDevices();
  const me = devs.find((d) => d.current);
  const known = (a) => typeof a === "string" && !!passkeyProviderName(a, i18n_t);
  const myAag = known(me?.store?.aaguid) ? me.store.aaguid.toLowerCase() : null;
  return devs.filter((d) => !d.current).map((d) => {
    const aag = known(d.store?.aaguid) ? d.store.aaguid.toLowerCase() : null;
    const kind = myAag && aag ? (aag === myAag ? "same" : "diff") : "unknown";
    return { name: d.name, kind, store: aag ? passkeyProviderName(aag, i18n_t) : null };
  });
}
function _pwPreConfirm() {
  return new Promise((resolve) => {
    const bg = document.getElementById("pw-pre-bg");
    if (!bg) { resolve(true); return; }
    const ul = document.getElementById("pw-pre-devices");
    ul.textContent = "";
    const rows = _pwPreRows();
    if (!rows.length) {
      const li = document.createElement("li");
      li.textContent = i18n_t("app.pw_pre.none");
      ul.append(li);
    }
    for (const r of rows) {
      const li = document.createElement("li");
      li.dataset.kind = r.kind;
      const n = document.createElement("strong");
      n.textContent = r.name || "(no name)";
      const st = document.createElement("span");
      st.className = "pw-pre-st";
      st.textContent = r.kind === "same" ? i18n_t("app.pw_pre.row_same", { store: r.store || "" })
        : r.kind === "diff" ? i18n_t("app.pw_pre.row_diff") : i18n_t("app.pw_pre.row_unknown");
      li.append(n, st);
      ul.append(li);
    }
    const cb = document.getElementById("pw-pre-have");
    const go = document.getElementById("pw-pre-go");
    const cancel = document.getElementById("pw-pre-cancel");
    cb.checked = false;
    go.disabled = true;
    const done = (v) => {
      cb.onchange = null; go.onclick = null; cancel.onclick = null; bg.onclick = null;
      bg.classList.add("hidden");
      resolve(v);
    };
    cb.onchange = () => { go.disabled = !cb.checked; };
    go.onclick = () => { if (cb.checked) done(true); };
    cancel.onclick = () => done(false);
    bg.onclick = (e) => { if (e.target === bg) done(false); };
    bg.classList.remove("hidden");
  });
}

// パスキー + Recovery で開いたあとに、 新しいマスターを決める (写しが無い・古いとき。 前は 2 か所に同じものがあった)
async function _bcSetNewMaster(rs, btn, tag = "BC-master-reset") {
  const newPw = await _promptNewMasterPassword(
    i18n_t("app.prompt.recovery_success_new_master_title") || "🔐 新しい Master Password を設定",
    i18n_t("app.prompt.recovery_success_new_master_hint") || "マスターパスワードを忘れたので、新しいマスターパスワードを設定します。次回からはマスターパスワード + Passkey で素早く unlock できます。"
  );
  if (!newPw) return false;   // キャンセルは無音
  const _fu = _pkFollowup(btn);   // 2 回目の認証の案内
  try {
    updateSaveStatusBadge("saving");
    console.log("[" + tag + "] calling changePasswordUI with newPw length=" + newPw.length);
    const r = await changePasswordUI(newPw, rs, undefined, { masterLang: _lastPromptedMasterLang, quickUnlock: { label: _quLabel() }, ..._fu.opts });
    console.log("[" + tag + "] changePasswordUI returned, new txid=" + r?.txid);
    state.password = newPw;
    updateSaveStatusBadge("saved", { txid: currentLatestTxId() });
    // 2026-11-21: この端末の古いパスキーを消すよう伝えたか
    toast(i18n_t("app.toast.master_reset") + " " + passkeyCleanupText(r?.passkeyCleanup, i18n_t, "old"), "ok", 12000);
    _quNewPasskeyNotice(r?.quickUnlock);   // 2026-11-23: マスターなし解錠が ON なら、 新しいパスキーにつなぎ直した
    return true;
  } catch (cpErr) {
    console.error("[" + tag + "] failed:", cpErr);
    updateSaveStatusBadge("error", { error: cpErr });
    const _fuText = passkeyFollowupFailedText(cpErr, i18n_t, "master");
    if (_fuText) toast(_fuText, "warn", 20000);
    else toast([i18n_t("app.toast.master_reset_failed", { reason: cpErr.message }), _orphanCleanupNote(cpErr)].filter(Boolean).join(" "), "warn", _orphanCleanupNote(cpErr) ? 15000 : 8000);
    return false;
  } finally {
    _fu.end();
  }
}

// 2026-11-15: 「📋 コピー」と「📸 画像で保存」(八巻さんが Recovery と同じく足すと決めた)。
//   コピーするのはマスターの文字列そのもの。 ダイスの言葉なら英語の 8 語 (どの言語の 8 つの欄にも、 1 つ目の欄にまとめて
//   貼れる。 「文字で入力」の欄にもそのまま貼れる)。 画像は _mpShowView で前もって作った PNG を、 押した処理の中ですぐ渡す。
document.getElementById("sec-mp-clip")?.addEventListener("click", () => {
  const shown = _mpShown;
  if (!shown?.master) return;
  navigator.clipboard.writeText(shown.master).then(() => {
    toast(i18n_t(shown.kind === "dice" ? "app.master_paper.copied_dice" : "app.master_paper.copied_text"), "ok", 9000);
  }).catch(() => {
    toast(i18n_t("app.toast.clipboard_access_denied"), "err", 6000);
  });
});

document.getElementById("sec-mp-image")?.addEventListener("click", () => {
  const blob = _mpShown?.png;
  if (!blob) { toast(i18n_t("app.master_paper.image_failed"), "err", 6000); return; }
  _saveMasterPng(blob);
});

// マスターの画像 (PNG) を渡す。 設定の「マスターを見る」と、 作る画面・変える画面の「📸 画像で保存」(2026-11-16) で使う。
//   押した処理の中で呼ぶ。 共有シートを開くまで await を挟まない (iPhone は押してから時間がたつと開けない)
async function _saveMasterPng(blob) {
  const file = new File([blob], "arpass-master.png", { type: "image/png" });
  // スマホ: 共有シート (「画像を保存」など)。 title や text を付けると「画像を保存」が出ない端末があるので、 ファイルだけ渡す
  if (_isMobileLike() && navigator.canShare?.({ files: [file] })) {
    try {
      await navigator.share({ files: [file] });
      toast(i18n_t("app.master_paper.image_saved"), "ok", 9000);
      return;
    } catch (e) {
      if (e?.name === "AbortError") return;   // やめた
      console.warn("[master-paper] navigator.share failed, fallback to download:", e?.message ?? e);
    }
  }
  // PC、 または共有シートが使えないとき: ダウンロード
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "arpass-master.png";
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
  toast(i18n_t("app.master_paper.image_downloaded"), "ok", 9000);
}

// 「📸 画像で保存」の画像 (PNG、 幅 800)。 紙のメモ (printMasterMemo) と同じ中身: 8 語 (表の言語と英語) か文字のマスター、
//   QR、 注意。 文字は端末のフォントで描く (16 言語)。 1 回目で高さを測り、 2 回目で描く。
//   d: masterForDisplay の結果。 qrText: masterQrText の結果
async function _renderMasterPng(d, qrText) {
  const W = 800, PAD = 56, INNER = W - PAD * 2;
  const SANS = "ui-sans-serif, -apple-system, system-ui, 'Segoe UI', 'Noto Sans', sans-serif";
  const MONO = "ui-monospace, 'SF Mono', Menlo, Consolas, monospace";
  const uiDir = document.documentElement.dir === "rtl" ? "rtl" : "ltr";
  const qrCanvas = _makeMasterQrCanvas(qrText);
  const today = new Date().toISOString().slice(0, 10);
  const meta = [i18n_t("app.master_paper.image_date", { date: today })];
  if (d.kind === "dice") meta.push(`${i18n_t("app.dice.memo_list")}: ${d.langName}`);
  const warns = ["app.dice.memo_warn_1", "app.dice.memo_warn_2", "app.dice.memo_warn_3",
    ...(d.kind === "dice" ? ["app.dice.memo_warn_4"] : []), "app.master_paper.image_e2e"].map((k) => i18n_t(k));

  // 幅に収まるように行を分ける。 日本語・中国語は 1 字ずつ、 ほかは語 (空白まで) ごと。 幅より長い語は字で分ける。
  //   「、」「。」「）」などは行の頭に来ないよう、 前の行に残す
  const TOKEN = /\s+|[\u3000-\u30ff\u3400-\u9fff\uf900-\ufaff\uff00-\uffef]|[^\s\u3000-\u30ff\u3400-\u9fff\uf900-\ufaff\uff00-\uffef]+/g;
  const NO_START = /^[、。，．）」』】！？：；ー・,.)\]!?:;]$/;
  function wrap(ctx, text, maxW) {
    const out = [];
    let line = "";
    for (const tok of String(text).match(TOKEN) || []) {
      const pieces = ctx.measureText(tok).width > maxW ? Array.from(tok) : [tok];
      for (const p of pieces) {
        const next = line + p;
        if (line.trim() && ctx.measureText(next).width > maxW && !NO_START.test(p)) { out.push(line.trimEnd()); line = /^\s+$/.test(p) ? "" : p; }
        else line = next;
      }
    }
    if (line.trim()) out.push(line.trimEnd());
    return out;
  }

  function layout(ctx, draw) {
    let y = 0;
    // align: "center" か "start" (左から書く言語は左、 アラビア語は右に寄せる)。 bullet: 頭に「•」を付け、 2 行目からは字下げ
    const text = (str, font, color, size, { align = "center", dir = uiDir, maxW = INNER, gap = 1.45, bullet = false } = {}) => {
      ctx.font = font;
      const ind = bullet ? Math.ceil(ctx.measureText("•  ").width) : 0;
      const lines = wrap(ctx, str, maxW - ind);
      lines.forEach((ln, i) => {
        y += size * gap;
        if (!draw) return;
        ctx.fillStyle = color;
        ctx.direction = dir;
        ctx.textAlign = align === "center" ? "center" : "start";
        const sign = dir === "rtl" ? -1 : 1;
        const x0 = align === "center" ? W / 2 : (dir === "rtl" ? W - PAD : PAD);
        if (bullet && i === 0) ctx.fillText("•", x0, y);
        ctx.fillText(ln, x0 + sign * ind, y);
      });
    };
    y += 24;
    text("🔑 " + i18n_t("app.dice.memo_title"), `700 34px ${SANS}`, "#6EE7B7", 34);
    for (const m of meta) text(m, `16px ${SANS}`, "#D1FAE5", 16);
    y += 6;
    text(i18n_t("app.master_paper.image_not_alone"), `600 17px ${SANS}`, "#FDE68A", 17);
    y += 22;
    if (d.kind === "dice") {
      const rowH = 54;
      d.words.forEach((w, k) => {
        const base = y + rowH * (k + 1) - 16;
        if (!draw) return;
        ctx.direction = "ltr";
        ctx.textAlign = "left";
        ctx.fillStyle = "#94A3B8";
        ctx.font = `600 20px ${SANS}`;
        ctx.fillText(String(k + 1) + ".", PAD + 8, base);
        // 語が長いときは字を小さくする (英語は右に小さく添える)
        const enW = d.lang !== "en" ? (ctx.font = `18px ${SANS}`, ctx.measureText(w.en).width) : 0;
        const avail = INNER - 60 - (enW ? enW + 24 : 0);
        let size = 30;
        ctx.font = `700 ${size}px ${SANS}`;
        while (size > 16 && ctx.measureText(w.word).width > avail) { size -= 2; ctx.font = `700 ${size}px ${SANS}`; }
        ctx.fillStyle = "#FFFFFF";
        ctx.fillText(w.word, PAD + 56, base);
        if (enW) {
          ctx.font = `18px ${SANS}`;
          ctx.fillStyle = "#A7F3D0";
          ctx.textAlign = "right";
          ctx.fillText(w.en, W - PAD - 8, base);
        }
      });
      y += rowH * d.words.length;
    } else {
      text(d.text, `700 26px ${MONO}`, "#FCD34D", 26, { dir: "ltr", gap: 1.5 });
      text(i18n_t("app.dice.memo_text_note"), `15px ${SANS}`, "#D1FAE5", 15);
    }
    y += 26;
    const box = 440, q = 400;
    if (draw) {
      ctx.fillStyle = "#FFFFFF";
      ctx.fillRect((W - box) / 2, y, box, box);
      ctx.imageSmoothingEnabled = false;
      ctx.drawImage(qrCanvas, (W - q) / 2, y + (box - q) / 2, q, q);
    }
    y += box;
    text(i18n_t("app.dice.memo_qr_caption"), `15px ${SANS}`, "#D1FAE5", 15);
    y += 18;
    text(i18n_t("app.dice.memo_warn_title"), `700 17px ${SANS}`, "#FCA5A5", 17, { align: "start" });
    for (const wl of warns) text(wl, `15px ${SANS}`, "#FECACA", 15, { gap: 1.5, align: "start", bullet: true });
    y += 10;
    text(i18n_t("app.dice.memo_open"), `14px ${SANS}`, "#CBD5E1", 14, { gap: 1.5, align: "start" });
    y += 36;
    return Math.ceil(y);
  }

  const canvas = document.createElement("canvas");
  canvas.width = W;
  canvas.height = 10;
  const H = layout(canvas.getContext("2d"), false);
  canvas.height = H;
  const ctx = canvas.getContext("2d");
  const grad = ctx.createLinearGradient(0, 0, 0, H);
  grad.addColorStop(0, "#022C22");
  grad.addColorStop(1, "#064E3B");
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, W, H);
  layout(ctx, true);
  return new Promise((resolve, reject) => {
    canvas.toBlob((b) => (b ? resolve(b) : reject(new Error("Failed to encode PNG"))), "image/png");
  });
}

// 「ドライブからマスターを消す」: 写しを消し、 消した印を残す (自動では入れ直さない)。 書き込みは次のふだんの書き込み
document.getElementById("sec-mp-remove")?.addEventListener("click", () => {
  if (!window.confirm(i18n_t("app.master_paper.remove_confirm"))) return;
  try {
    removeMasterCopyNow(state.vault);
    scheduleSave(state.vault);
    _mpHideView();
    _mpRender();
    toast(i18n_t("app.master_paper.removed_toast"), "ok", 8000);
  } catch (e) {
    _mpShowErr(document.getElementById("sec-mp-err"), e);
  }
});

// --- Phase 7.0w-AH/AP: Show Recovery from vault (with biometric gate) ---
document.getElementById("sec-show-rs-btn")?.addEventListener("click", async () => {
  const errEl = document.getElementById("sec-show-rs-err");
  errEl.classList.add("hidden");
  errEl.textContent = "";
  try {
    // 1. Biometric ゲート: Passkey 認証で本人確認 (PRF を取り出すわけではない、認証だけ)。 返った PRF はすぐ消す
    const credIdHint = readMeta()?.credentialId ? b64uDecode(readMeta().credentialId) : null;
    (await authenticateWithPasskey(credIdHint))?.prfOutput?.fill(0);

    // 2. vault に encryptedRecovery が無い or 旧 v1 形式なら、紙からの migration を促す
    const vault = currentVault();
    const er = vault?.encryptedRecovery;
    if (!er || er.v !== 2) {
      // 紙手入力 modal を開く (続きは rs-from-paper-save handler が処理)
      document.getElementById("rs-from-paper-input").value = "";
      document.getElementById("rs-from-paper-err").classList.add("hidden");
      document.getElementById("rs-from-paper-bg").classList.remove("hidden");
      return;
    }

    // 3. 復号して modal で表示
    const recoverySecret = await getDecryptedRecoveryFromVault();
    if (!recoverySecret) {
      errEl.textContent = i18n_t("app.show_recovery.err_decrypt_failed");
      errEl.classList.remove("hidden");
      return;
    }
    _openShowRecoveryModal(recoverySecret);
  } catch (e) {
    console.warn("[show-rs] failed:", e);
    if (e?.name === "NotAllowedError") {
      // user cancelled biometric
      errEl.textContent = i18n_t("app.show_recovery.err_biometric_cancelled");
    } else {
      errEl.textContent = i18n_t("app.show_recovery.err_generic", { reason: e?.message || String(e) });
    }
    errEl.classList.remove("hidden");
  }
});

// --- Phase 7.0w-AH: paper-from-Recovery migration save ---
document.getElementById("rs-from-paper-save")?.addEventListener("click", async () => {
  const input = document.getElementById("rs-from-paper-input").value.trim();
  const errEl = document.getElementById("rs-from-paper-err");
  errEl.classList.add("hidden");
  if (!input.match(/^RS1-/i)) {
    errEl.textContent = i18n_t("app.rs_paper.err_format");
    errEl.classList.remove("hidden");
    return;
  }
  try {
    // Phase 7.0w-AP fix.4: deferSave 方式 — session 注入 + vault に in-memory で
    // encryptedRecovery を埋め、scheduleSave で編集バッジ 'dirty' を立てる。
    // 実 Arweave 書込はロック時 flush または手動バッジクリックで bundle される。
    await injectEncryptedRecoveryNow(input);
    scheduleSave(state.vault);  // 編集バッジ → '未保存' に
    document.getElementById("rs-from-paper-bg").classList.add("hidden");
    toast(i18n_t("app.toast.rs_paper_saved"), "ok", 6000);
    _openShowRecoveryModal(input);
  } catch (e) {
    errEl.textContent = i18n_t("app.rs_paper.err_save_failed", { reason: e?.message || String(e) });
    errEl.classList.remove("hidden");
  }
});
document.getElementById("rs-from-paper-cancel")?.addEventListener("click", () => {
  document.getElementById("rs-from-paper-bg").classList.add("hidden");
});

// Phase 7.0w-AH: helper — show Recovery modal をユーザーが閉じるまで開く
function _openShowRecoveryModal(recoverySecret) {
  const bg = document.getElementById("show-recovery-bg");
  const box = document.getElementById("show-rs-box");
  const qr = document.getElementById("show-rs-qr");
  box.textContent = recoverySecret;
  qr.innerHTML = generateQrSvg(recoverySecret);
  bg.classList.remove("hidden");
}

document.getElementById("show-rs-close")?.addEventListener("click", () => {
  // メモリから wipe — 表示用に DOM に残った文字列もクリア
  const box = document.getElementById("show-rs-box");
  const qr = document.getElementById("show-rs-qr");
  if (box) box.textContent = "";
  if (qr) qr.innerHTML = "";
  _clearPrintPages();   // 印刷用の Recovery キットも消す
  document.getElementById("show-recovery-bg").classList.add("hidden");
});

document.getElementById("show-rs-copy")?.addEventListener("click", () => {
  const box = document.getElementById("show-rs-box");
  if (!box?.textContent) return;
  navigator.clipboard.writeText(box.textContent).then(() => {
    toast(i18n_t("app.toast.rs_copied"), "ok", 3000);
  }).catch(() => {
    toast(i18n_t("app.toast.rs_copy_failed"), "warn", 3000);
  });
});

document.getElementById("show-rs-print")?.addEventListener("click", () => {
  // 2026-11-15: 以前は window.print() だけで、 Recovery キットに中身を入れていなかった (空の型が印刷された)。
  //   表示中の Recovery で Recovery キットを作って印刷する (作成のあとの「今すぐ印刷」と同じ)。
  const code = document.getElementById("show-rs-box")?.textContent;
  if (!code) { toast(i18n_t("app.toast.no_recovery_shown"), "err"); return; }
  printEmergencyKit(code);
});

// Phase 7.5ZZ: show-recovery 再表示画面からも 「画像で保存」 できるように
document.getElementById("show-rs-save-image")?.addEventListener("click", () => {
  _saveRecoveryPng(document.getElementById("show-rs-box")?.textContent);
});
// Recovery を画像で保存 (再表示の画面と「全部入れ替える」の画面で使う)。 スマホは共有シート、 PC はダウンロード
async function _saveRecoveryPng(code) {
  if (!code) { toast(i18n_t("app.toast.no_recovery_shown"), "err"); return; }
  try {
    const pngBlob = await renderRecoveryAsPng(code);
    const file = new File([pngBlob], "arpass-recovery.png", { type: "image/png" });

    const mobile = _isMobileLike();
    const canShareFiles = !!(navigator.canShare && navigator.canShare({ files: [file] }));

    if (mobile && canShareFiles) {
      try {
        await navigator.share({
          files: [file],
          title: "Arpass Recovery Secret",
          text: "Arpass Recovery Secret — 安全な場所に保管してください",
        });
        toast(i18n_t("app.recovery.toast_image_shared") ||
              "保存しました。 E2E 暗号化を有効にしてください。", "ok", 6000);
        return;
      } catch (e) {
        if (e?.name === "AbortError") return;
        console.warn("[show-recovery] navigator.share failed:", e?.message ?? e);
      }
    }

    // PC または share API 失敗時: download
    const url = URL.createObjectURL(pngBlob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "arpass-recovery.png";
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    toast(i18n_t("app.recovery.toast_image_downloaded") ||
          "画像をダウンロードしました。 安全な場所に保管してください。", "ok", 6000);
  } catch (e) {
    console.error("[show-recovery] save-image failed:", e);
    toast((i18n_t("app.recovery.toast_image_failed") || "画像保存に失敗しました") +
          ": " + (e?.message ?? e), "err");
  }
}

// --- Passkey を追加 (設定「この端末で Passkey を追加」) ---
// 2026-11-17: いつも「追加」。 新しいパスキーを今のブラウザの保管場所に 1 本作り、 envelope に w.b / w.c を足す。
//   replaceCredIdHash は渡さないので、 今あるパスキーはドライブにも保管場所にも残る (v8 の user.id は毎回
//   違うので、 同じ保管場所でも別のパスキーとして並ぶ)。 以前の文言の「更新 / 上書き」は誤りだった。
document.getElementById("sec-pk-btn")?.addEventListener("click", async () => {
  const pw = document.getElementById("sec-pk-pw").value;
  const rs = document.getElementById("sec-pk-rs").value.trim();
  const err = document.getElementById("sec-pk-err");
  err.classList.add("hidden");
  if (!pw) { err.textContent = i18n_t("app.error.current_master_required"); err.classList.remove("hidden"); return; }
  if (!rs) { err.textContent = i18n_t("app.error.recovery_required"); err.classList.remove("hidden"); return; }
  // Passkey の登録はドライブ全体をその場で書き込む (書き込み待ちの変更も入る) ので、待ちがあれば先に確かめる
  if (!(await confirmWriteWithPending("app.write_confirm.what_passkey_add"))) return;
  const btn = document.getElementById("sec-pk-btn");
  btn.disabled = true;
  btn.innerHTML = '<span class="spin"></span> ' + escape(i18n_t("app.settings.pk_adding"));
  const _fu = _pkFollowup(btn);   // 2 回目の認証の案内
  try {
    // task16 (2026-07-17): rs (Recovery Secret) を addCredentialOnThisDevice に渡す。
    //   passkey 解錠 session は recovery を持たないため、これが無いと
    //   「Recovery を要する操作です」で失敗していた。backend 側で appNameTag 一致を
    //   検証し、誤 Recovery で孤児パスキーを作らない。v8 なので他端末の passkey は
    //   上書きされず coexist する (新規追加として登録)。
    // 2026-07-17: パスキー追加も Arweave 書込み(新 txid)を伴うので、ヘッダの
    //   保存ステータスバッジにも saving→saved を出して一貫させる (従来は toast のみで
    //   「保存された表示が出ない」と分かりにくかった)。
    updateSaveStatusBadge("saving");
    const _pkRes = await addCredentialOnThisDevice(pw, _defaultPasskeyDisplayName(), { recoverySecret: rs, quickUnlock: { label: _quLabel() }, ..._fu.opts });
    markVaultWritten(state.vault);
    updateSaveStatusBadge("saved", { txid: _pkRes?.txid ?? currentLatestTxId() });
    await refreshHeader();
    toast(i18n_t("app.toast.passkey_registered_new"), "ok");
    _quNewPasskeyNotice(_pkRes?.quickUnlock);   // 2026-11-23: マスターなし解錠が ON なら、 新しいパスキーにつなぎ直した
    closeSettings();
  } catch (e) {
    updateSaveStatusBadge("error", { error: e });
    if (!_showPasskeyFollowupFailed(err, e, "add")) showSaveError(err, e, i18n_t("app.error.failed"));
  } finally {
    _fu.end();
    btn.disabled = false;
    btn.textContent = i18n_t("app.settings.btn_pk_update");
  }
});

// --- Re-issue Recovery Secret ---
// 2026-10-27: Case B（完全再発行）を本番で一時停止した（main dbeb8006）。見つかった不具合:
//   ① 直後の保存が必ず版の競合（上書き確認）になる（サーバの migrateAccount が latestVaultTxId / vaultSlots を引き継がない）
//   ② 実行した端末でもパスワード＋Passkey で開けなくなる（outer 鍵が Passkey の user.id に入ったまま古い）
//   ③ 保存に使う _session.mekKey が旧 MEK のまま（そのまま保存すると本体が旧 MEK で暗号化される）
//   ④ records の BEK / CEK（と2段階認証の秘密キー）を新 MEK で包み直していない
// ①〜④ は staging で修正し（1ffc2bed / 2638c3e7）、2026-10-27 に staging で確認済み。2026-10-28 本番でも再開。
// 再び止めるときは false にする（選択肢が隠れ、停止のお知らせ sec-rs-caseb-paused が出る）。
const CASE_B_ENABLED = true;

document.getElementById("sec-rs-btn")?.addEventListener("click", async () => {
  const pw = document.getElementById("sec-rs-pw").value;
  const err = document.getElementById("sec-rs-err");
  err.classList.add("hidden");
  if (!pw) { err.textContent = i18n_t("app.error.current_master_required"); err.classList.remove("hidden"); return; }
  const caseChoice = document.querySelector('input[name="rs-case"]:checked')?.value || "A";
  // 2026-11-20: Recovery が公開の場所で見つかっているときは Case A では足りない (個人は B を選んでもらう。
  //   ビジネスは B が使えないので止めないが、 A では片付かないことを確かめる)
  if (_leakBlocksCaseA(caseChoice)) {
    err.textContent = i18n_t("app.leak.need_case_b");
    err.classList.remove("hidden");
    return;
  }
  if (_leakWarnsBusinessCaseA(caseChoice) && !confirm(i18n_t("app.leak.business_case_a_warn"))) return;
  if (caseChoice === "B" && !CASE_B_ENABLED) {
    err.textContent = i18n_t("app.settings.incident_case_b_paused");
    err.classList.remove("hidden");
    return;
  }
  // Case B は本格 rotation で巻き戻せないので確認 dialog
  if (caseChoice === "B") {
    const ok = confirm(
      i18n_t("app.confirm.case_b_intro") +
      i18n_t("app.confirm.case_b_li_1") +
      i18n_t("app.confirm.case_b_li_2") +
      i18n_t("app.confirm.case_b_li_3") +
      i18n_t("app.confirm.case_b_li_passkey") +
      i18n_t("app.confirm.case_b_li_4") +
      i18n_t("app.confirm.continue_q")
    );
    if (!ok) return;
  }
  // Recovery の再発行はドライブ全体をその場で書き込む (書き込み待ちの変更も入る) ので、待ちがあれば先に確かめる
  if (!(await confirmWriteWithPending("app.write_confirm.what_recovery_reissue"))) return;
  const btn = document.getElementById("sec-rs-btn");
  btn.disabled = true;
  btn.innerHTML = `<span class="spin"></span> ${i18n_t("app.button.issuing")}`;
  try {
    const result = caseChoice === "B"
      ? await reissueRecovery_caseB(pw, {
          // 2026-11-19: 読めないアーカイブがあるときは、 それでも続けるかを聞く (答えなし・キャンセルはやめる)。
          //   missing (今は読めない、 404 など): 続けると、 あとで読めるようになっても中のファイルは開けなくなる。
          //   lost (鍵がほどけない・取り直しても復号できない): 進めても失うものは増えない。
          confirmUnreadableArchives: async (list) => {
            const lost = list.filter((a) => a.kind === "lost");
            const missing = list.filter((a) => a.kind !== "lost");
            if (missing.length && !confirm(i18n_t("app.recovery.archive_missing_confirm", { list: _archiveListText(missing) }))) return false;
            if (lost.length && !confirm(i18n_t("app.recovery.archive_unreadable_confirm", { list: _archiveListText(lost) }))) return false;
            return true;
          },
        })
      : await reissueRecovery_caseA(pw);
    await _reissueAfterSuccess(caseChoice, result, pw, btn);
  } catch (e) {
    if (e?.code === "archive_unreadable_cancelled") return;   // 開けないアーカイブの確認で「やめる」
    if (e?.migratePending) {                                  // 2026-11-20: 書き込み済み・口座の移し替え待ち (Case B)
      _caseBShowPending(e, pw, false);
      return;
    }
    if (e?.writeUnknown) {                                    // 2026-11-20: 書き込みが済んだかを確かめられなかった (Case B)
      _caseBShowWriteUnknown(e, pw);
      return;
    }
    if (e?.code === "archive_transient") {                   // アーカイブを一時的に読めない: 少し待ってやり直す
      err.textContent = i18n_t("app.records.archive_transient");
      err.classList.remove("hidden");
      return;
    }
    if (e?.code === "archive_changed") {                     // パスキーを待つ間にアーカイブの状態が変わった
      err.textContent = i18n_t("app.records.archive_changed");
      err.classList.remove("hidden");
      return;
    }
    showSaveError(err, e, i18n_t("app.error.failed"));
  } finally {
    btn.disabled = !!pendingMigrationStatus();   // 移し替え待ちの間は、 もう一度押させない
    btn.textContent = i18n_t("app.button.issue_new_recovery");
  }
});

// Recovery の再発行が済んだあと (Case A / B。 Case B の「続きをやる」で済んだときも)
async function _reissueAfterSuccess(caseChoice, result, pw, btn) {
  const recoverySecret = result.newRecovery;
  state.latestTxId = result.txid ?? null;
  _maybeShowRecoveryLeakNotice();   // 2026-11-20: Case B なら消え (新しいアカウント)、 Case A なら出たまま
  if (caseChoice === "B") {
    // vault は包み直し済みの内容に揃っている (同じオブジェクトを中身ごと入れ替え済み)
    state.vault = currentVault();
  }
  // ② Recovery を再発行すると (Case A でも B でも) outer 鍵が変わり、この端末の古い Passkey では
  //   パスワード＋Passkey で開けなくなるため、新しい鍵を入れた Passkey を作り直す (生体認証を求められる)。
  //   2026-11-07: 以前は Case B だけ作り直していて、Case A の後はどの端末でもパスワード＋Passkey で
  //   開けなくなっていた。失敗しても新 Recovery は必ず表示する。
  if (result.oldCredIdHash) {
    const _fu = _pkFollowup(btn);   // 2 回目の認証の案内
    try {
      const rebind = await addCredentialOnThisDevice(pw, _defaultPasskeyDisplayName(), {
        replaceCredIdHash: result.oldCredIdHash,
        quickUnlock: { label: _quLabel() },   // 2026-11-23: マスターなし解錠が ON なら、 新しいパスキーでつなぎ直す
        ..._fu.opts,
      });
      if (rebind?.txid) state.latestTxId = rebind.txid;
      // 2026-11-21: 作り直しが保存できたので、 古いパスキー (この端末のものと、 行に残っているほかの端末のもの) を消すよう伝えた
      const _pc = rebind?.passkeyCleanup;
      const _note = _pc ? [passkeyCleanupText(_pc, i18n_t, "old"), passkeyOthersText(_pc, _pc.others, i18n_t)].filter(Boolean).join(" ") : "";
      toast([i18n_t("app.toast.caseb_passkey_rebound"), _note].filter(Boolean).join(" "), "ok", _note ? 16000 : 8000);
      _quNewPasskeyNotice(rebind?.quickUnlock);
    } catch (e) {
      console.warn("[case" + caseChoice + "] passkey re-registration failed:", e?.message || e);
      // 2 回目の認証が終わらなかったときは、 保管場所に残ったパスキーを消すよう添える
      const _fuText = passkeyFollowupFailedText(e, i18n_t, "add");
      toast((_fuText ? _fuText + " " : "") + i18n_t("app.error.caseb_passkey_rebind_failed"), "err", _fuText ? 20000 : 15000);
    } finally {
      _fu.end();
    }
  }
  markVaultWritten(state.vault);
  // Reuse the same recovery-show view to display + require confirmation.
  document.getElementById("rs-box").textContent = recoverySecret;
  document.getElementById("rs-qr").innerHTML = generateQrSvg(recoverySecret);
  document.getElementById("rs-confirm").checked = false;
  document.getElementById("rs-continue").disabled = true;
  closeSettings();
  showView("recoveryShow");
  const caseLabel = caseChoice === "B" ? i18n_t("app.button.case_b_full_rotation") : i18n_t("app.button.case_a_light_rotation");
  toast(i18n_t("app.toast.recovery_issued", { label: caseLabel }), "ok", 8000);
}

// 2026-11-20: Case B の書き込み済み・口座の移し替え待ち。 新しい Recovery は新しい版を開くのに要るので、 すぐ見せて保存してもらう
//   (「Recovery を表示」と同じ画面)。 「続きをやる」で移し替えをやり直し、 済んだらいつもの続き (パスキーの作り直し・表示)。
const _cbPending = { pw: null, newRecovery: null, busy: false };
function _caseBShowPending(e, pw, final) {
  _syncMigrateHold();
  if (pw) _cbPending.pw = pw;
  if (e?.newRecovery) _cbPending.newRecovery = e.newRecovery;
  const err = document.getElementById("sec-rs-err");
  const reason = e?.message || String(e);
  err.style.whiteSpace = "pre-line";
  err.textContent = final
    ? i18n_t("app.recovery.migrate_failed_final_caseb", { reason })
    : [i18n_t("app.recovery.migrate_pending_caseb"), i18n_t("app.ra.reason", { reason })].join("\n");
  if (pendingMigrationStatus()) err.append(_migrateButton(i18n_t("app.ra.btn_resume"), "btn-primary", _caseBResume));
  if (_cbPending.newRecovery) {
    err.append(_migrateButton(i18n_t("app.recovery.btn_show_new_recovery"), "btn-outline", () => _openShowRecoveryModal(_cbPending.newRecovery)));
  }
  if (final) err.append(_migrateButton(i18n_t("app.button.reload_page"), "btn-outline", () => { try { location.reload(); } catch (_) {} }));
  err.classList.remove("hidden");
  const rsBtn = document.getElementById("sec-rs-btn");
  if (rsBtn && pendingMigrationStatus()) rsBtn.disabled = true;
  if (!final && _cbPending.newRecovery) _openShowRecoveryModal(_cbPending.newRecovery);
}
function _caseBShowWriteUnknown(e, pw) {
  _syncMigrateHold();
  const first = !_cbPending.newRecovery;
  if (pw) _cbPending.pw = pw;
  if (e?.newRecovery) _cbPending.newRecovery = e.newRecovery;
  const err = document.getElementById("sec-rs-err");
  err.style.whiteSpace = "pre-line";
  err.textContent = [i18n_t("app.recovery.write_unknown_caseb"), i18n_t("app.ra.reason", { reason: e?.message || String(e) })].join("\n");
  if (pendingMigrationStatus()) err.append(_migrateButton(i18n_t("app.ra.btn_check"), "btn-primary", _caseBResume));
  if (_cbPending.newRecovery) {
    err.append(_migrateButton(i18n_t("app.recovery.btn_show_new_recovery"), "btn-outline", () => _openShowRecoveryModal(_cbPending.newRecovery)));
  }
  err.classList.remove("hidden");
  const rsBtn = document.getElementById("sec-rs-btn");
  if (rsBtn && pendingMigrationStatus()) rsBtn.disabled = true;
  if (first && _cbPending.newRecovery) _openShowRecoveryModal(_cbPending.newRecovery);
}
async function _caseBResume(ev) {
  if (_cbPending.busy) return;
  _cbPending.busy = true;
  const phaseBefore = pendingMigrationStatus()?.phase;
  const b = ev?.currentTarget;
  if (b) {
    b.disabled = true;
    b.innerHTML = `<span class="spin"></span> ${escape(i18n_t(phaseBefore === "write_unknown" ? "app.ra.checking" : "app.ra.resuming"))}`;
  }
  const err = document.getElementById("sec-rs-err");
  try {
    const result = await resumePendingMigrationUI();
    _syncMigrateHold();
    const pw = _cbPending.pw;
    _cbPending.pw = null; _cbPending.newRecovery = null;
    err.classList.add("hidden");
    err.textContent = "";
    const rsBtn = document.getElementById("sec-rs-btn");
    if (rsBtn) rsBtn.disabled = false;
    await _reissueAfterSuccess("B", result, pw, rsBtn);
  } catch (e) {
    if (e?.writeUnknown) _caseBShowWriteUnknown(e, null);
    else if (e?.code === "write_not_landed") {
      // 確かめたら書いていなかった: 作り直していない (今の Recovery のまま)。 もう一度押せる
      _cbPending.pw = null; _cbPending.newRecovery = null;
      err.style.whiteSpace = "pre-line";
      err.textContent = i18n_t("app.recovery.write_not_landed_caseb");
      err.classList.remove("hidden");
      const rsBtn = document.getElementById("sec-rs-btn");
      if (rsBtn) { rsBtn.disabled = false; rsBtn.textContent = i18n_t("app.button.issue_new_recovery"); }
    } else _caseBShowPending(e, null, !(phaseBefore === "write_unknown" && e?.migratePending));
  } finally {
    _cbPending.busy = false;
    _syncMigrateHold();
  }
}

// =====================================================================
// 2026-11-20: 「全部入れ替える」 (個人のふつうのドライブ。 八巻さん「作って」)
//   設定の sec-ra で今のマスターを確かめる → replace-all-bg で 1 新しいマスター (ダイスの言葉) → 2 新しい Recovery
//   (印刷・画像・コピーと「保存しました」の確かめ) → 3 入れ替える (replaceAllCredentialsUI、 書き込み 1 回) → 片付けの案内
//   (古い紙・古いパスキーの一覧と消し方・Signal API・大事なパスワード・ほかの端末)。
//   新しいマスターと Recovery は、 入れ替える前に保存してもらう (作成の画面と同じ)。 閉じるときに画面とメモリから消す。
// =====================================================================
//   2026-11-20: 「今のマスターのまま」も選べる (八巻さん「足して」)。 mode: "new" (ダイスの言葉、 最初はこちら) / "keep"。
//   keep は古い Recovery の紙を自分で焼ける人だけ。 漏れの知らせがあるときは強い注意と確かめ、 自分で決めた昔のマスター
//   (ダイスの言葉でない。 QR と同じ見分け方 = masterQrText の d / t) ならダイスの言葉をすすめる。
const _ra = { creator: null, current: null, currentIsDice: null, currentLang: null, mode: "new",
  master: null, masterLang: null, recovery: null, busy: false };
function _raMode() {
  return document.querySelector('#replace-all-bg input[name="ra-master-mode"]:checked')?.value === "keep" ? "keep" : "new";
}
// 「今のまま」用の文があればそれ (cancel_confirm / fail_*)
function _raText(key, vars) {
  return i18n_t(_ra.mode === "keep" ? key + "_keep" : key, vars);
}
function _raApplyMode() {
  _ra.mode = _raMode();
  const keep = _ra.mode === "keep";
  document.getElementById("ra-new-wrap")?.classList.toggle("hidden", keep);
  document.getElementById("ra-keep-leak")?.classList.toggle("hidden", !(keep && !!knownRecoveryLeakNotice()));
  document.getElementById("ra-keep-text")?.classList.toggle("hidden", !(keep && _ra.currentIsDice === false));
  const n = document.getElementById("ra-master-next");
  if (n) n.disabled = keep ? !_ra.current : !_ra.master;
  document.querySelectorAll("#replace-all-bg [data-ra-mode]").forEach((el) => {
    el.classList.toggle("hidden", el.getAttribute("data-ra-mode") !== _ra.mode);
  });
}
function _raStep(name) {
  document.querySelectorAll("#replace-all-bg [data-ra-step]").forEach((el) => {
    el.classList.toggle("hidden", el.getAttribute("data-ra-step") !== name);
  });
  try {
    const bg = document.getElementById("replace-all-bg");
    bg.scrollTop = 0;
    const m = bg.querySelector(".modal"); if (m) m.scrollTop = 0;   // 狭い画面では modal の中が送られる
  } catch (_) {}
}
function _raSetNav(enabled) {
  document.querySelectorAll("#replace-all-bg [data-ra-action]").forEach((b) => { b.disabled = !enabled; if (enabled) b.classList.remove("hidden"); });
}
function _raWipe() {
  _ra.current = null; _ra.currentIsDice = null; _ra.currentLang = null;
  _ra.master = null; _ra.masterLang = null; _ra.recovery = null;
  const rNew = document.querySelector('#replace-all-bg input[name="ra-master-mode"][value="new"]');
  if (rNew) rNew.checked = true;   // 最初はダイスの言葉
  const box = document.getElementById("ra-rs-box"); if (box) box.textContent = "";
  const qr = document.getElementById("ra-rs-qr"); if (qr) qr.innerHTML = "";
  const c = document.getElementById("ra-rs-confirm"); if (c) c.checked = false;
  const n1 = document.getElementById("ra-master-next"); if (n1) n1.disabled = true;
  const n2 = document.getElementById("ra-rs-next"); if (n2) n2.disabled = true;
  try { _ra.creator?.reset(); } catch (_) {}
  _clearPrintPages();
  const err = document.getElementById("ra-commit-err");
  if (err) { err.textContent = ""; err.classList.add("hidden"); }
  const commit = document.getElementById("ra-commit"); if (commit) { commit.disabled = false; commit.classList.remove("hidden"); }
  _raSetNav(true);
  _raApplyMode();
}
function _raClose() {
  _raWipe();
  document.getElementById("replace-all-bg")?.classList.add("hidden");
}
async function _raOpen() {
  if (!_ra.creator) {
    const host = document.getElementById("ra-dice");
    _ra.creator = mountMasterCreate(host, {
      tr: i18n_t,
      uiLang: i18n_getLang(),
      introKey: null,   // 説明は上の app.ra.step1_intro
      onConfirmed: (m) => {
        _ra.master = m;
        _ra.masterLang = _ra.creator?.lang ?? null;
        const b = document.getElementById("ra-master-next"); if (b && _ra.mode === "new") b.disabled = false;
      },
      onInvalidate: () => {
        _ra.master = null;
        const b = document.getElementById("ra-master-next"); if (b && _ra.mode === "new") b.disabled = true;
      },
      makeQrSvg: _makeMasterQrSvg,
      beforePrint: _beforePrint,
      print: _printMasterMemoNow,
      ..._MASTER_CREATE_EXTRAS,
    });
  } else {
    _ra.creator.reset();
  }
  _ra.recovery = await newReplacementRecovery();
  _raApplyMode();
  _raStep("master");
  document.getElementById("replace-all-bg")?.classList.remove("hidden");
}

document.getElementById("sec-ra-btn")?.addEventListener("click", async () => {
  const err = document.getElementById("sec-ra-err");
  const btn = document.getElementById("sec-ra-btn");
  err.classList.add("hidden");
  const pw = document.getElementById("sec-ra-pw")?.value || "";
  if (!pw) { err.textContent = i18n_t("app.error.current_master_required"); err.classList.remove("hidden"); return; }
  if (!canReplaceAllCredentials()) { err.textContent = i18n_t("app.ra.err_failed", { reason: "not_eligible" }); err.classList.remove("hidden"); return; }
  if (state.readOnly || state.serviceDown) {
    err.textContent = state.readOnly ? i18n_t("app.error.drive_readonly_frozen") : i18n_t("app.error.cannot_connect_billing_view_only");
    err.classList.remove("hidden");
    return;
  }
  // 今のマスターを先に確かめる (違うと、 新しいマスターと Recovery を書き留めたあとで止まるので)。
  //   開くときに打ったマスターと同じなら確かめ済み。 違う・無い (素早い解錠で開いた) ときは、 この端末のパスキーで確かめる
  const label = btn.textContent;
  btn.disabled = true;
  btn.innerHTML = `<span class="spin"></span> ${escape(i18n_t("app.ra.checking"))}`;
  try {
    if (!(typeof state.password === "string" && state.password && state.password === pw)) {
      const r = await verifyCurrentMaster(pw);
      if (!r.ok) {
        err.textContent = (r.code === "master_wrong" || r.code === "stale")
          ? i18n_t("app.ra.err_wrong")
          : i18n_t("app.ra.err_failed", { reason: r.code || "?" });
        err.classList.remove("hidden");
        return;
      }
    }
    _raWipe();
    _ra.current = pw;
    _ra.currentLang = _diceLangOf("sec-ra-pw");   // 「今のまま」のときの写しの言語 (8 つの欄で打ったとき)
    try { _ra.currentIsDice = (await masterQrText(pw)).startsWith("arpass-master:v1:d:"); } catch (_) { _ra.currentIsDice = null; }
    _clearDiceMasterInput("sec-ra-pw");
    await _raOpen();
  } catch (e) {
    _ra.current = null;
    err.textContent = i18n_t("app.ra.err_failed", { reason: e?.message || String(e) });
    err.classList.remove("hidden");
  } finally {
    btn.disabled = false;
    btn.textContent = label;
  }
});

document.querySelectorAll('#replace-all-bg input[name="ra-master-mode"]').forEach((r) => r.addEventListener("change", _raApplyMode));
document.getElementById("ra-use-dice")?.addEventListener("click", () => {
  const rNew = document.querySelector('#replace-all-bg input[name="ra-master-mode"][value="new"]');
  if (rNew) rNew.checked = true;
  _raApplyMode();
});
document.getElementById("ra-master-next")?.addEventListener("click", () => {
  if (!_ra.recovery) return;
  if (_ra.mode === "keep") {
    if (!_ra.current) return;
    // Recovery が漏れているときは、 はっきり確かめてから進む (止めはしない)
    if (knownRecoveryLeakNotice() && !confirm(i18n_t("app.ra.keep_leak_confirm"))) return;
  } else if (!_ra.master) return;
  const recoverySecret = _ra.recovery;   // lint:security (5): generateQrSvg は Recovery (RS1-) だけ
  document.getElementById("ra-rs-box").textContent = recoverySecret;
  try { document.getElementById("ra-rs-qr").innerHTML = generateQrSvg(recoverySecret); }
  catch (e) { console.warn("[replace-all] QR failed:", e?.message || e); document.getElementById("ra-rs-qr").innerHTML = ""; }
  document.getElementById("ra-rs-confirm").checked = false;
  document.getElementById("ra-rs-next").disabled = true;
  _raStep("recovery");
});
document.getElementById("ra-rs-confirm")?.addEventListener("change", (e) => {
  document.getElementById("ra-rs-next").disabled = !e.target.checked;
});
document.getElementById("ra-rs-copy")?.addEventListener("click", () => {
  if (!_ra.recovery) return;
  navigator.clipboard.writeText(_ra.recovery).then(
    () => toast(i18n_t("app.toast.rs_copied"), "ok", 3000),
    () => toast(i18n_t("app.toast.rs_copy_failed"), "warn", 3000),
  );
});
document.getElementById("ra-rs-print")?.addEventListener("click", () => {
  if (!_ra.recovery) { toast(i18n_t("app.toast.no_recovery_shown"), "err"); return; }
  printEmergencyKit(_ra.recovery);
});
document.getElementById("ra-rs-save-image")?.addEventListener("click", () => _saveRecoveryPng(_ra.recovery));
document.getElementById("ra-rs-next")?.addEventListener("click", () => {
  if (!document.getElementById("ra-rs-confirm").checked) return;
  document.getElementById("ra-commit-err").classList.add("hidden");
  _raStep("commit");
});
document.querySelectorAll("#replace-all-bg [data-ra-action]").forEach((b) => b.addEventListener("click", () => {
  if (_ra.busy) return;
  const a = b.getAttribute("data-ra-action");
  if (a === "back-master") _raStep("master");
  else if (a === "back-recovery") _raStep("recovery");
  else if (a === "cancel" && confirm(_raText("app.ra.cancel_confirm"))) _raClose();
}));

document.getElementById("ra-commit")?.addEventListener("click", async () => {
  if (_ra.busy) return;
  const err = document.getElementById("ra-commit-err");
  err.classList.add("hidden");
  const keep = _ra.mode === "keep";
  const newMaster = keep ? _ra.current : _ra.master;
  if (!_ra.current || !newMaster || !_ra.recovery) { _raStep("master"); return; }
  // 入れ替えはドライブ全体をその場で書き込む (書き込み待ちの変更も入る) ので、 待ちがあれば先に確かめる
  if (!(await confirmWriteWithPending("app.write_confirm.what_recovery_reissue"))) return;
  const btn = document.getElementById("ra-commit");
  const deviceName = _defaultPasskeyDisplayName();
  _ra.deviceName = deviceName;
  _ra.busy = true;
  _raSetNav(false);
  btn.disabled = true;
  btn.innerHTML = `<span class="spin"></span> ${escape(i18n_t("app.ra.committing"))}`;
  const _fu = _pkFollowup(btn);   // 新しいパスキーの 2 回目の認証の案内
  let written = false;
  try {
    const res = await replaceAllCredentialsUI(_ra.current, newMaster, _ra.recovery, {
      deviceName,
      keepMaster: keep,
      masterLang: keep ? _ra.currentLang : _ra.masterLang,
      // 読めないアーカイブがあるときは、 それでも続けるかを聞く (Case B と同じ)
      confirmUnreadableArchives: async (list) => {
        const lost = list.filter((a) => a.kind === "lost");
        const missing = list.filter((a) => a.kind !== "lost");
        if (missing.length && !confirm(i18n_t("app.recovery.archive_missing_confirm", { list: _archiveListText(missing) }))) return false;
        if (lost.length && !confirm(i18n_t("app.recovery.archive_unreadable_confirm", { list: _archiveListText(lost) }))) return false;
        return true;
      },
      ..._fu.opts,
    });
    written = true;
    await _raOnSuccess(res, newMaster, deviceName);
  } catch (e) {
    if (e?.code === "archive_unreadable_cancelled") return;
    if (e?.migratePending) {   // 書き込み済み・口座の移し替え待ち: 「続きをやる」を出す (やめる・戻るは出さない)
      written = true;
      _raShowPending(e, false);
      return;
    }
    if (e?.writeUnknown) {     // 2026-11-20: 書き込みの返事が無く、 済んだかを確かめられなかった: 「確かめる」を出す
      written = true;
      _raShowWriteUnknown(e);
      return;
    }
    let msg;
    if (e?.code === "archive_transient") msg = i18n_t("app.records.archive_transient");
    else if (e?.code === "archive_changed") msg = i18n_t("app.records.archive_changed");
    else if (e?.replaceAllStage === "written" || e?.replaceAllStage === "done") msg = _raText("app.ra.fail_written");
    else if (e?.replaceAllStage === "passkey_created") msg = _raText("app.ra.fail_passkey_created", { name: deviceName, cleanup: passkeyCleanupText(e?.passkeyCleanup, i18n_t, "new") });
    else msg = _raText("app.ra.fail_before");
    const fuText = passkeyFollowupFailedText(e, i18n_t, "add");
    err.textContent = [fuText, msg, i18n_t("app.ra.reason", { reason: e?.message || String(e) })].filter(Boolean).join("\n");
    if (e?.replaceAllStage === "written" || e?.replaceAllStage === "done") {
      // 新しい組で書き込み済み: もう一度押させない。 やめる・戻るも出さない (新しいマスターと Recovery を捨てさせない)
      btn.classList.add("hidden");
      document.querySelectorAll("#replace-all-bg [data-ra-step='commit'] [data-ra-action]").forEach((b) => b.classList.add("hidden"));
      const rl = document.createElement("button");
      rl.type = "button";
      rl.className = "btn-primary";
      rl.style.cssText = "display:block; margin-top:8px;";
      rl.textContent = i18n_t("app.button.reload_page");
      rl.addEventListener("click", () => { try { location.reload(); } catch (_) {} });
      err.append(rl);
      written = true;
    }
    err.classList.remove("hidden");
  } finally {
    _fu.end();
    _ra.busy = false;
    if (!written) _raSetNav(true);
    btn.disabled = false;
    btn.textContent = i18n_t("app.ra.btn_commit");
  }
});

// 入れ替えが済んだあと (そのまま済んだときと、 「続きをやる」で済んだとき)
async function _raOnSuccess(res, newMaster, deviceName) {
  _syncMigrateHold();
  state.latestTxId = res.txid ?? null;
  state.vault = currentVault();
  if (newMaster) state.password = newMaster;   // このあとのマスター (素早い解錠を ON にし直すときなど)
  markVaultWritten(state.vault);
  _maybeShowRecoveryLeakNotice();   // 新しいアカウントには知らせが無い → 消える
  let sig = null;
  try {
    // 2026-11-21: ほかの端末の古いパスキーも、 行に credential ID が残っていれば伝える (この端末と同じパスワードマネージャーに
    //   あるときだけ消える)。 入れ替えたあとは、 古いパスキーはどの組でも最新の版を開けない
    const _rowIds = (Array.isArray(res.oldPasskeys) ? res.oldPasskeys : []).map((pk) => pk?.credentialId).filter(Boolean);
    sig = await signalOldPasskeysGone({
      oldCredentialIds: [res.oldCredentialId, ..._rowIds].filter(Boolean),
      oldUserHandles: res.oldUserHandle ? [res.oldUserHandle] : [],
      newCredentialId: res.newCredentialId,
      newUserHandle: res.newUserHandle,
    });
  } catch (e) { console.warn("[replace-all] signal failed:", e?.message || e); }
  _raRenderDone(res, sig, deviceName);
  // 新しいマスター・Recovery を画面とメモリから消す (保存は済んでいる)
  _ra.current = null; _ra.master = null; _ra.masterLang = null; _ra.recovery = null; _ra.currentLang = null;
  document.getElementById("ra-rs-box").textContent = "";
  document.getElementById("ra-rs-qr").innerHTML = "";
  document.getElementById("ra-commit-err").classList.add("hidden");
  try { _ra.creator?.reset(); } catch (_) {}
  _clearPrintPages();
  _raStep("done");
  try { renderDeviceList(); renderQuickUnlockSection(); renderSupportId(); } catch (_) {}
  toast(i18n_t("app.ra.done_title"), "ok", 6000);
}

// 2026-11-20: 書き込みのあとの口座の移し替え待ち (八巻さん「頼む」)。 この画面に残っている古い署名鍵でしか移せないので、
//   閉じる・読み込み直す・自動ロックを止め (beforeunload / __arpassHoldLock)、 「続きをやる」でやり直す。
//   読み込み直す案内は、 続きも駄目だったときの最後だけ (新しい紙を捨てない・サポートへ)。
function _syncMigrateHold() {
  try { window.__arpassHoldLock = !!pendingMigrationStatus(); } catch (_) {}
}
window.addEventListener("beforeunload", (e) => {
  try {
    if (!pendingMigrationStatus()) return;
    e.preventDefault();
    e.returnValue = "";
  } catch (_) {}
});
function _migrateButton(label, cls, onClick) {
  const b = document.createElement("button");
  b.type = "button";
  b.className = cls;
  b.style.cssText = "display:block; margin-top:8px;";
  b.textContent = label;
  b.addEventListener("click", onClick);
  return b;
}
function _raShowPending(e, final) {
  _syncMigrateHold();
  const err = document.getElementById("ra-commit-err");
  document.getElementById("ra-commit")?.classList.add("hidden");
  document.querySelectorAll("#replace-all-bg [data-ra-step='commit'] [data-ra-action]").forEach((b) => b.classList.add("hidden"));
  const reason = e?.message || String(e);
  err.textContent = final
    ? i18n_t("app.ra.migrate_failed_final", { reason })
    : [i18n_t("app.ra.migrate_pending"), i18n_t("app.ra.reason", { reason })].join("\n");
  if (pendingMigrationStatus()) err.append(_migrateButton(i18n_t("app.ra.btn_resume"), "btn-primary", _raResume));
  if (final) err.append(_migrateButton(i18n_t("app.button.reload_page"), "btn-outline", () => { try { location.reload(); } catch (_) {} }));
  err.classList.remove("hidden");
}
// 2026-11-20: 書き込みの返事が届かず、 済んだかどうかを確かめられなかった。 新しい紙も古い紙も捨てさせない。 保存も止まる
function _raShowWriteUnknown(e) {
  _syncMigrateHold();
  const err = document.getElementById("ra-commit-err");
  document.getElementById("ra-commit")?.classList.add("hidden");
  document.querySelectorAll("#replace-all-bg [data-ra-step='commit'] [data-ra-action]").forEach((b) => b.classList.add("hidden"));
  err.textContent = [i18n_t("app.ra.write_unknown"), i18n_t("app.ra.reason", { reason: e?.message || String(e) })].join("\n");
  if (pendingMigrationStatus()) err.append(_migrateButton(i18n_t("app.ra.btn_check"), "btn-primary", _raResume));
  err.classList.remove("hidden");
}
// 確かめたら書いていなかった: いつもの「入れ替えはしていません」 (新しいパスキーは消す) に戻し、 もう一度押せるようにする
function _raShowNotWritten(e) {
  _syncMigrateHold();
  const err = document.getElementById("ra-commit-err");
  err.textContent = [i18n_t("app.ra.write_checked_absent"), _raText("app.ra.fail_passkey_created", { name: _ra.deviceName || "", cleanup: passkeyCleanupText(e?.passkeyCleanup, i18n_t, "new") })].join("\n");
  const commit = document.getElementById("ra-commit");
  if (commit) { commit.classList.remove("hidden"); commit.disabled = false; commit.textContent = i18n_t("app.ra.btn_commit"); }
  _raSetNav(true);
  err.classList.remove("hidden");
}
async function _raResume(ev) {
  if (_ra.busy) return;
  _ra.busy = true;
  const phaseBefore = pendingMigrationStatus()?.phase;
  const b = ev?.currentTarget;
  if (b) {
    b.disabled = true;
    b.innerHTML = `<span class="spin"></span> ${escape(i18n_t(phaseBefore === "write_unknown" ? "app.ra.checking" : "app.ra.resuming"))}`;
  }
  try {
    const res = await resumePendingMigrationUI();
    await _raOnSuccess(res, _ra.mode === "keep" ? _ra.current : _ra.master, _ra.deviceName);
  } catch (e) {
    if (e?.writeUnknown) _raShowWriteUnknown(e);
    else if (e?.code === "write_not_landed") _raShowNotWritten(e);
    else _raShowPending(e, !(phaseBefore === "write_unknown" && e?.migratePending));   // 書き込みを確かめた直後の移し替えの失敗は、 まだ最後ではない
  } finally {
    _ra.busy = false;
    _syncMigrateHold();
  }
}

// 片付けの案内: 古いパスキーの一覧 (名前・保管場所)、 新しいパスキーの名前、 Signal API の結果
function _raRenderDone(res, sig, newName) {
  document.getElementById("ra-keep-new").textContent = i18n_t("app.ra.g_keep_new", { name: newName });
  const list = Array.isArray(res?.oldPasskeys) ? res.oldPasskeys : [];
  document.getElementById("ra-old-title").textContent = i18n_t("app.ra.g_old_list_title", { n: list.length });
  const ul = document.getElementById("ra-old-list");
  ul.textContent = "";
  for (const pk of list) {
    const li = document.createElement("li");
    const row = i18n_t("app.ra.g_old_row", { name: pk?.name || i18n_t("app.ra.g_old_noname"), store: describePasskeyStore(pk, i18n_t) });
    li.textContent = pk?.credIdHash && pk.credIdHash === res.oldCredIdHash ? `${row} (${i18n_t("app.ra.g_this_device")})` : row;
    ul.append(li);
  }
  const sent = sig ? (sig.sent?.unknown || 0) + (sig.sent?.allAccepted || 0) : 0;
  const supported = !!(sig && (sig.supported?.unknown || sig.supported?.allAccepted));
  const parts = [];
  if (sent > 0) parts.push(i18n_t("app.ra.g_signal_sent"));
  else if (!supported) parts.push(i18n_t("app.ra.g_signal_unsupported"));
  // ほかの端末のパスキー: 行に credential ID があれば伝えている (同じパスワードマネージャーにあるときだけ消える)、 無ければ伝えられない
  const _others = list.filter((pk) => !pk?.credIdHash || pk.credIdHash !== res.oldCredIdHash);
  const _o = { withId: _others.filter((pk) => pk?.credentialId).length, withoutId: _others.filter((pk) => !pk?.credentialId).length };
  const _ot = passkeyOthersText(sig, _o, i18n_t);
  if (_ot) parts.push(_ot);
  document.getElementById("ra-signal").textContent = parts.join(" ");
}
document.getElementById("ra-done")?.addEventListener("click", () => {
  _raClose();
  closeSettings();
});

// =====================================================================
// Vault view — list + search
// =====================================================================
document.getElementById("search").addEventListener("input", (e) => {
  state.filter = e.target.value.toLowerCase();
  renderList();
});

document.getElementById("add-btn").addEventListener("click", () => {
  if (state.readOnly) {
    toast(i18n_t("app.toast.readonly_drive"), "err");
    return;
  }
  openModal(null);
});

/**
 * Toggle UI affordances that should be disabled when the active vault is
 * in read-only mode (e.g. server has migrated the vault id to a new one
 * via Recovery re-issue, or it's frozen for a chargeback dispute). We
 * preemptively dim the controls so the user understands they can't edit
 * — relying solely on the save-time 410/423 error feels surprising.
 */
function syncReadOnlyState() {
  // Phase 5.3-E: ロックの理由を統合判定
  //   readOnly: vault が migrated/frozen
  //   serviceDown: 課金サーバ (/api/*) に接続不能 — 一時的、復旧で解除
  const cantWrite = !!state.readOnly || !!state.serviceDown;
  const reason =
    state.readOnly  ? i18n_t("app.error.drive_readonly_frozen")
    : state.serviceDown ? i18n_t("app.error.cannot_connect_billing_view_only")
    : "";

  const addBtn = document.getElementById("add-btn");
  if (addBtn) {
    addBtn.disabled = cantWrite;
    addBtn.title = reason;
  }
  const emptyImportBtn = document.getElementById("list-empty-csv-import");
  if (emptyImportBtn) {
    emptyImportBtn.disabled = cantWrite;
    emptyImportBtn.title = reason;
  }
  // Modal save button: hide entirely when read-only so the modal becomes
  // a viewer; otherwise let syncSaveButtonToCredits pick the right text.
  const saveBtn = document.getElementById("m-save");
  const deleteBtn = document.getElementById("m-delete");
  if (state.readOnly) {
    // 永久 read-only (migration/freeze) — 完全に非表示
    if (saveBtn) saveBtn.classList.add("hidden");
    if (deleteBtn) deleteBtn.classList.add("hidden");
  } else if (state.serviceDown) {
    // 一時的 down — ボタンは出すけど disabled で「💤 サービス復旧待ち」表示
    if (saveBtn) {
      saveBtn.classList.remove("hidden");
      saveBtn.disabled = true;
      saveBtn.textContent = i18n_t("app.label.waiting_service_recovery");
      saveBtn.title = i18n_t("app.error.billing_unreachable_save_blocked");
    }
    if (deleteBtn) {
      deleteBtn.disabled = true;
      deleteBtn.title = i18n_t("app.error.billing_unreachable_short");
    }
  } else {
    if (saveBtn) {
      saveBtn.classList.remove("hidden");
      saveBtn.disabled = false;
      // テキストは syncSaveButtonToCredits が再設定
    }
    if (deleteBtn) {
      deleteBtn.disabled = false;
      deleteBtn.title = "";
    }
  }
}

document.getElementById("lock-btn-global")?.addEventListener("click", async () => {
  // Phase 6.7-9: lock 前に flush。失敗 (Arweave 障害等) なら confirm で
  // user 判断を仰ぎ、データ消失を silent に起こさない。
  // 2026-11: 書き込み待ちがあれば、書き込んでロック / 書き込まずにロック / 戻る を選んでもらう。
  try {
    const status = getSaveStatus();
    if (status.state === "dirty" || status.state === "error") {
      const answer = await openWriteConfirm("lock");
      if (answer === "cancel") return;
      if (answer === "write") {
        toast(i18n_t("app.toast.saving_in_progress"), "");
        const result = await flushSaveDebounce();
        if (result && result.ok === false) {
          const proceed = confirm(i18n_t("app.confirm.flush_failed_proceed_lock"));
          if (!proceed) return;  // abort lock — user can retry
        }
      }
      // "discard": 書き込まずにロック (書き込み待ちの変更は reload で消える)
    } else if (status.state === "saving") {
      toast(i18n_t("app.toast.saving_in_progress"), "");
      const result = await flushSaveDebounce();
      // flushSaveDebounce は throw せず { ok, error } を返すので、戻り値 check 必須
      if (result && result.ok === false) {
        const proceed = confirm(i18n_t("app.confirm.flush_failed_proceed_lock"));
        if (!proceed) return;  // abort lock — user can retry
      }
    }
  } catch (e) {
    console.warn("[lock] flush threw before lock:", e);
    const proceed = confirm(i18n_t("app.confirm.flush_threw_proceed_lock"));
    if (!proceed) return;
  }
  // Phase 7.0w-AK: lock 時に location.reload() に戻す。
  // Phase 6.8.32 / 6.8.34 で in-place 切替に変更した理由 (CSP の inline script
  // 制約 + Cloudflare Bot Fight Mode の challenge 再起動による真っ白画面) は、
  // 以降の改修 (cache-bust 強化、_headers の Cache-Control 整備、Web Analytics 注入
  // 受容) で十分に緩和された。
  //
  // reload に戻すメリット:
  //   - state cleanup の漏れ (header / financial display / modal / 検索 input
  //     等の細々した DOM 残留) に依存しないクリーンな初期状態を保証
  //   - 旧 vault のデータが DOM に痕跡として残るリスクの排除
  //   - lockSession() の zero-fill 範囲外の閉じ忘れ object を JS GC に任せる
  //
  // flush + lockSession + clearSavePending は reload 前に実行することで、
  // 未保存変更の保護と in-memory secret の即時無効化を維持。
  clearSavePending();
  lockSession();
  location.reload();
});

// =====================================================================
// Android TWA autofill 保存 → deep link 取り込み
// native の onSaveRequest が arpass.io/app#arpass_add=<b64url(JSON{site,user,pw})> で開く。
// URL fragment はサーバに送られない。解錠後に「追加」モーダルを事前入力で開き、
// ユーザーが確認して通常保存する (native 書込みコード不要・成否が UI で見える)。
// =====================================================================
let _pendingAddEntry = null;
let _pendingAddApplied = false;
// iOS の「パスワード」アプリから直接届いた一覧（_receiveCxImport）。解錠まで持つ
let _pendingCxImport = null;
function _parsePendingAdd() {
  try {
    const m = (location.hash || "").match(/arpass_add=([A-Za-z0-9_-]+)/);
    if (!m) return;
    const b64 = m[1].replace(/-/g, "+").replace(/_/g, "/");
    // NOTE: モジュール内に HTML エスケープ用の local function escape() があり
    // 組み込み escape() を shadow するため、従来の decodeURIComponent(escape(atob()))
    // 方式は JSON を壊して必ず parse 失敗していた。TextDecoder で UTF-8 復号する。
    const _bin = atob(b64);
    const _bytes = Uint8Array.from(_bin, (c) => c.charCodeAt(0));
    const o = JSON.parse(new TextDecoder().decode(_bytes));
    if (o && (o.site || o.user || o.pw)) {
      _pendingAddEntry = {
        site: String(o.site || ""), url: String(o.url || ""), user: String(o.user || ""), pw: String(o.pw || ""),
      };
      _pendingAddApplied = false; // 新しい取り込みは未適用に戻す (warm/2回目以降も動く)
    }
  } catch (e) { console.warn("[pending-add] parse failed:", e?.message); }
  // 機微情報を URL/履歴から即時消す
  try { history.replaceState(null, "", location.pathname + location.search); } catch {}
  // 既に解錠済みなら即適用 (warm: arpass が開いた状態で deep link が来たケース)
  try { _maybeApplyPendingAdd(); } catch {}
}
_parsePendingAdd();
// arpass が既に開いている状態で deep link が来ると hash だけ変わり再ロードされず
// _parsePendingAdd が再実行されない (解錠済みで「画面遷移だけ」になる不具合)。hashchange で拾う。
window.addEventListener("hashchange", _parsePendingAdd);
function _maybeApplyPendingAdd() {
  if (!_pendingAddEntry || _pendingAddApplied || !isUnlocked()) return;
  _pendingAddApplied = true;
  const data = _pendingAddEntry; _pendingAddEntry = null;
  try {
    openModal(null);
    const s = document.getElementById("m-site"); if (s) s.value = data.site;
    // url にもドメインを入れる。空だと詳細モーダルの「開く」ボタン (d-url-open) が
    // 機能しないため。ボタン側が http 始まりでなければ https:// を補完する。
    const ul = document.getElementById("m-url"); if (ul) ul.value = data.url ? String(data.url) : (data.site ? "https://" + String(data.site).replace(/^https?:\/\//, "") : "");
    const u = document.getElementById("m-user"); if (u) u.value = data.user;
    const p = document.getElementById("m-pw");   if (p) p.value = data.pw;
  } catch (e) { console.warn("[pending-add] apply failed:", e?.message); }
}

// 言語を切り替えたら、 出ている知らせを描き直す (2026-11-21)
onLangChange(() => { try { renderHistoryFallbackBanner(); } catch (_) {} });
// 2026-11-21: 知らせの「Recovery とパスキーで開く」。 ロックして読み込み直し、 解錠の画面でパスキー + Recovery の欄を開いておく
//   (印の名前は関数の中に直に書く。 起動の途中で解錠の画面を出すとき、 このあたりの const がまだ無いことがあるため)
function _openPkRsUnlock() {
  try { sessionStorage.setItem("arpass.unlock.pkRs", "1"); } catch (_) {}
  try { lockSession(); } catch (_) {}
  try { location.reload(); } catch (_) {}
}
function _applyUnlockPkRsFlag() {
  let on = false;
  try { on = sessionStorage.getItem("arpass.unlock.pkRs") === "1"; if (on) sessionStorage.removeItem("arpass.unlock.pkRs"); } catch (_) { on = false; }
  if (!on) return;
  // 2026-11-22: 個人の通常モードは、 「開けないとき」を「Recovery の紙」と「この電話の顔・指紋」を選んだ状態で開く
  if (_unlockIsPersonalLayout()) {
    _unlState().step = "have";
    _unlState().have = { m: false, r: true, p: true };
    _renderUnlockStep();
    setTimeout(() => { try { document.getElementById("unlock-have-next")?.focus(); } catch (_) {} }, 50);
    return;
  }
  const d = document.getElementById("unlock-recovery-details");
  if (d) d.open = true;
  document.getElementById("unlock-pk-rs-hint")?.classList.remove("hidden");
  setTimeout(() => {
    try { d?.scrollIntoView({ block: "center" }); document.getElementById("recovery-input")?.focus(); } catch (_) {}
  }, 50);
}

function renderHistoryFallbackBanner() {
  const el = document.getElementById("history-fallback-banner");
  if (!el) return;
  const info = (typeof currentRestoredFromHistory === "function") ? currentRestoredFromHistory() : null;
  if (!info) { el.classList.add("hidden"); el.innerHTML = ""; return; }
  const sh = (x) => x ? (String(x).slice(0, 10) + "…") : "?";
  // 2026-11-21 (八巻さん「言い換えと知らせの文」): 文を i18n にし、 誤りを直した。 この知らせが出るのは、 外側の封は開けたのに
  //   最新の版の鍵 (w.b) にこの端末のパスキーが無いとき (別の端末でマスターを変えたあと、 ここで古いマスターを打った など)。
  //   前の文の「壊れている可能性」「この版のまま保存すれば続行できる」は誤り (Fix1 2026-07-17 から、 この状態の保存は
  //   fallback_write_blocked で止まる)。 txid は短くして文字として入れる (innerHTML に差し込まない)。
  el.textContent = "";
  const _ac = info.via === "ac";              // マスター + Recovery で、 最新でない版を開いた (2026-11-21)
  const _replaced = info.via === "replaced";  // 鍵を入れ替えたドライブを、 入れ替える前の組で開いた (2026-11-21)
  const _textKey = _replaced ? "app.history_fallback.text_replaced" : (_ac ? "app.history_fallback.text_ac" : "app.history_fallback.text");
  // 2026-11-21 (八巻さん「作って」): 新しいマスターが分からないときの道。 マスターの変更は、 ほかの端末のパスキーの BC の包み
  //   (パスキー + Recovery) を残すので、 この端末のパスキー + Recovery で最新の版が開く (何も消えない)。 AB の知らせと、
  //   この端末にパスキーがあるときの AC の知らせに出す。 入れ替え済みの知らせには出さない (古い Recovery では開かない)
  const _pkRs = !_replaced && (!_ac || !!readMeta()?.credentialId);
  const _mainText = i18n_t(_textKey, { restored: sh(info.restoredTxid), latest: sh(info.latestTxid) });
  const _sep = /[。！？]$/.test(_mainText) ? "" : " ";   // 日本語・中国語の文は空白でつながない
  el.append(document.createTextNode(_mainText + (_pkRs ? _sep + i18n_t("app.history_fallback.pk_rs_hint") : "") + " "));
  const _retry = document.createElement("button");
  _retry.id = "history-retry-btn";
  _retry.type = "button";
  _retry.style.cssText = "margin-left:8px;";
  _retry.textContent = i18n_t(_replaced ? "app.history_fallback.btn_relock" : (_ac ? "app.history_fallback.btn_reopen" : "app.history_fallback.btn_retry"));
  el.append(_retry);
  if (_pkRs) {
    const _pkRsBtn = document.createElement("button");
    _pkRsBtn.id = "history-pk-rs-btn";
    _pkRsBtn.type = "button";
    _pkRsBtn.style.cssText = "margin-left:8px;";
    _pkRsBtn.textContent = i18n_t("app.history_fallback.btn_pk_rs");
    _pkRsBtn.onclick = _openPkRsUnlock;
    el.append(_pkRsBtn);
  }
  el.classList.remove("hidden");
  if (_replaced) {
    // 入れ替え済み: 「最新を再試行」は出さない。 ロックして、 入れ替えたあとの組で開き直してもらう
    _retry.onclick = () => { try { lockSession(); } catch (_) {} try { location.reload(); } catch (_) {} };
    return;
  }
  if (_ac) {
    // AC には「この端末のパスキー」が無い (retryLatestForRestoredSession は必ず device_missing になる)。
    //   読み込み直して解錠の画面に戻し、 今のマスター + Recovery で開き直してもらう
    _retry.onclick = () => { try { location.reload(); } catch (_) {} };
    return;
  }
  const btn = document.getElementById("history-retry-btn");
  if (btn) btn.onclick = async () => {
    // 2026-07-13: 単純 reload だと wrap 欠落端末で無限ループ。 まず最新を検査する。
    btn.disabled = true;
    const _orig = btn.textContent;
    btn.textContent = i18n_t("app.history_retry.checking") || "確認中…";
    let res;
    try { res = await retryLatestForRestoredSession(); }
    catch (e) { res = { status: "fetch_failed", message: e?.message }; }
    if (res?.status === "retryable" || res?.status === "refreshed") {
      // この端末の wrap が最新にある (= 伝播完了)。 解錠し直せば最新が開ける。
      location.reload();
      return;
    }
    btn.disabled = false;
    btn.textContent = _orig;
    if (res?.status === "device_missing") {
      // reload しても永久に開けない → 復旧導線を案内 (ループ回避)。
      // 2026-11-21: 新しいマスターが分からないときの道 (この端末のパスキー + Recovery) も添える
      const _dm = i18n_t("app.history_retry.device_missing") ||
        "この端末のパスキーは、最新の版の鍵に入っていません。今のマスターパスワード＋Recovery で開き直し、この端末のパスキーを登録し直してください。";
      toast(_dm + (/[。！？]$/.test(_dm) ? "" : " ") + i18n_t("app.history_fallback.pk_rs_hint"), "warn", 18000);
    } else if (res?.status === "nochange") {
      toast(i18n_t("app.history_retry.nochange") || "サーバ上の最新は変わっていません。", "info", 6000);
    } else {
      toast(i18n_t("app.history_retry.fetch_failed") ||
        "最新版をまだ取得できません (配信待ちの可能性)。 数分後にもう一度お試しください。",
        "warn", 10000);
    }
  };
}

// 一覧の2段階認証コード（docs/totp-spec.md §6）。詳細画面と同じく 1 秒ごとに残り秒数を更新し、
// 周期が変わったエントリだけコードを計算し直す（毎回 Rust でほどいて捨てる）。
// 一覧を描き直したとき・ロックで vault が無くなったとき・一覧が画面から外れたときに止める。
let _listTotpTicker = null;

function stopListTotpTicker() {
  if (_listTotpTicker) {
    clearInterval(_listTotpTicker);
    _listTotpTicker = null;
  }
}

// 2026-12-07: 見た目を認証アプリに寄せた（八巻さん「せめて MS のものくらいに」）。
//   コードは 3 桁ずつ空けて大きく出し、残り秒数は輪（数字入り）で見せる。残り 5 秒からは赤。
//   コピーは表示の文字ではなく、押した時点で計算し直したコードを渡す（copy-totp / d-totp-copy）。
const TOTP_LOW_SECONDS = 5;
const TOTP_RING_SVG = '<svg viewBox="0 0 24 24" aria-hidden="true"><circle class="ring-bg" cx="12" cy="12" r="10"/><circle class="ring-fg" cx="12" cy="12" r="10" pathLength="100" stroke-dasharray="100" stroke-dashoffset="0"/></svg>';

// 「482913」→「482 913」。8 桁は 4 桁ずつ、7 桁は 3 + 4。数字でないもの（「—」）はそのまま
function formatTotpCode(code) {
  const s = String(code ?? "");
  if (!/^\d{6,8}$/.test(s)) return s;
  const cut = s.length === 8 ? 4 : 3;
  return s.slice(0, cut) + " " + s.slice(cut);
}

// 名前から決まる色相（頭文字の丸の色）。同じ名前ならいつも同じ色
function avatarHue(name) {
  let h = 0;
  for (const ch of String(name || "?")) h = (h * 31 + ch.codePointAt(0)) >>> 0;
  return h % 360;
}

// 輪と数字を残り秒数に合わせる。ring は .totp-ring、codeEl は色を変えるコード
function paintTotpRing(ring, codeEl, period, now) {
  const left = secondsRemaining(period, now);
  const low = left <= TOTP_LOW_SECONDS;
  const num = ring.querySelector(".totp-left");
  if (num) num.textContent = String(left);
  ring.setAttribute("aria-label", i18n_t("app.totp.remaining", { seconds: left }));
  ring.setAttribute("title", i18n_t("app.totp.remaining", { seconds: left }));
  const fg = ring.querySelector(".ring-fg");
  if (fg) fg.setAttribute("stroke-dashoffset", String(Math.round((1 - left / period) * 1000) / 10));
  ring.classList.toggle("low", low);
  codeEl?.classList.toggle("low", low);
}

function startListTotpTicker(listEl) {
  stopListTotpTicker();
  const lines = [...listEl.querySelectorAll(".totp-line[data-totp-id]")];
  if (!lines.length) return;
  const lastStep = new Map();
  const failed = new Set();
  const tick = async () => {
    if (!state.vault || !listEl.isConnected) { stopListTotpTicker(); return; }
    const now = Date.now();
    for (const line of lines) {
      const id = line.dataset.totpId;
      const entry = state.vault.entries.find((x) => x.id === id);
      if (!entry?.totp?.wrapped) continue;
      const period = entry.totp.period ?? 30;
      const codeEl = line.querySelector(".totp-code");
      paintTotpRing(line.querySelector(".totp-ring"), codeEl, period, now);
      const step = Math.floor(now / 1000 / period);
      if (lastStep.get(id) === step || failed.has(id)) continue;
      lastStep.set(id, step);
      try {
        codeEl.textContent = formatTotpCode(await totpCodeForEntry(entry, now));
      } catch (_) {
        failed.add(id);  // 一覧ではトーストを出さない（詳細画面を開けば理由が出る）
        codeEl.textContent = "—";
      }
    }
  };
  tick();
  _listTotpTicker = setInterval(tick, 1000);
}

function renderList() {
  // 履歴フォールバックで古い版を開いている時は常設バナーで明示する。
  renderHistoryFallbackBanner();
  // Phase 7.x: vault サイズが容量上限に近づいたら常設 banner を出す/消す。
  renderVaultCapacityBanner();
  const el = document.getElementById("list");
  const emptyEl = document.getElementById("list-empty");
  const entries = (state.vault?.entries ?? []).filter((e) => {
    // Phase 7.0r: hidden フラグ付き entries (settings 用 API キーなど) は一覧から除外
    if (e.hidden) return false;
    const q = state.filter;
    if (!q) return true;
    return (e.site || "").toLowerCase().includes(q) ||
      (e.user || "").toLowerCase().includes(q) ||
      (e.url || "").toLowerCase().includes(q);
  });
  stopListTotpTicker();
  if (!entries.length) {
    el.innerHTML = "";
    emptyEl.classList.toggle("hidden", (state.vault?.entries ?? []).length > 0);
    if ((state.vault?.entries ?? []).length > 0) {
      el.innerHTML = `<div class="empty"><p>${i18n_t("app.text.no_matching_entries")}</p></div>`;
    }
    _maybeApplyPendingAdd();  // 空 / フィルタ0件でも、ロック→解錠後の保留登録は適用する
    _maybeApplyCxImport();
    return;
  }
  emptyEl.classList.add("hidden");
  const totpUi = isTotpUiEnabled();
  el.innerHTML = entries.map((e) => {
    const initial = [...(e.site || "?")][0].toUpperCase();
    const totp = totpUi && !!e.totp?.wrapped;
    // 2 行目: ユーザ名 · URL。スマホではユーザ名だけ（URL は CSS で隠す。ユーザ名が無ければ行ごと隠す）
    const sub = (e.user ? `<span class="sub-user">${escape(e.user)}</span>` : "—") +
      (e.url ? `<span class="sub-url"> · ${escape(e.url)}</span>` : "");
    // 2段階認証: 大きいコード（押すとコピー）と残り秒数の輪。🔢 のボタンはコードそのものに置き換えた (2026-12-07)
    const copyTitle = escape(i18n_t("app.totp.btn_copy_code_title"));
    return `
      <div class="entry${totp ? " has-totp" : ""}" data-id="${e.id}">
        <div class="favicon" style="--av: ${avatarHue(e.site)}">${escape(initial)}</div>
        <div class="main">
          <div class="title">${escape(e.site || i18n_t("app.entry.untitled"))}</div>
          <div class="sub${e.user ? "" : " no-user"}">${sub}</div>
          ${totp ? `<div class="totp-line" data-totp-id="${escape(e.id)}"><button type="button" class="totp-code" data-action="copy-totp" data-id="${escape(e.id)}" title="${copyTitle}" aria-label="${escape(i18n_t("app.totp.code_label"))}">··· ···</button><span class="totp-ring" role="timer">${TOTP_RING_SVG}<span class="totp-left"></span></span></div>` : ""}
        </div>
        <div class="actions">
          <button class="icon-btn" title="${i18n_t("app.toast.copied_user")}" data-action="copy-user" data-id="${e.id}">👤</button>
          <button class="icon-btn" title="${i18n_t("app.entry.copy_password")}" data-action="copy-pw" data-id="${e.id}">🔑</button>
        </div>
      </div>
    `;
  }).join("");

  // Row click → detail modal
  el.querySelectorAll(".entry").forEach((div) => {
    div.addEventListener("click", (ev) => {
      const btn = ev.target.closest("[data-action]");
      if (btn) {
        ev.stopPropagation();
        const id = btn.dataset.id;
        const entry = state.vault.entries.find((x) => x.id === id);
        if (!entry) return;
        if (btn.dataset.action === "copy-user") {
          navigator.clipboard.writeText(entry.user ?? "").then(() => toast(i18n_t("app.toast.copied_user"), "ok"));
        } else if (btn.dataset.action === "copy-pw") {
          navigator.clipboard.writeText(entry.pw ?? "").then(() => toast(i18n_t("app.toast.copied_password"), "ok"));
        } else if (btn.dataset.action === "copy-totp") {
          // 表示中の値ではなく、押した時点のコードを計算してコピーする（周期の境目で古いコードを渡さない）
          totpCodeForEntry(entry, Date.now())
            .then((code) => navigator.clipboard.writeText(code))
            .then(() => toast(i18n_t("app.totp.toast_code_copied"), "ok"))
            .catch((e) => toast(i18n_t("app.totp.err_code_failed", { reason: e?.message || String(e) }), "err"));
        }
        return;
      }
      openDetail(div.dataset.id);
    });
  });
  startListTotpTicker(el);
  _maybeApplyPendingAdd();
  _maybeApplyCxImport();
}

// =====================================================================
// Detail modal
// =====================================================================
const detailBg = document.getElementById("detail-bg");
function openDetail(id) {
  const e = state.vault.entries.find((x) => x.id === id);
  if (!e) return;
  document.getElementById("d-title").textContent = e.site || i18n_t("app.entry.untitled");
  // 保存値は ISO 文字列。ほかの日時と同じく端末の書式で見せる（読めない値はそのまま）
  const updatedAt = e.updatedAt ? new Date(e.updatedAt) : null;
  const updatedText = !e.updatedAt ? "—" : (isNaN(updatedAt) ? String(e.updatedAt) : updatedAt.toLocaleString());
  document.getElementById("d-sub").textContent = i18n_t("app.label.updated_at", { date: updatedText });
  document.getElementById("d-user").value = e.user ?? "";
  document.getElementById("d-pw").value = e.pw ?? "";
  document.getElementById("d-pw").type = "password";
  document.getElementById("d-url").value = e.url ?? "";
  document.getElementById("d-notes").value = e.notes ?? "";
  detailBg.classList.remove("hidden");
  detailBg.dataset.id = id;
  startTotpTicker(e);
}
document.getElementById("d-close").addEventListener("click", () => detailBg.classList.add("hidden"));
document.getElementById("d-edit").addEventListener("click", () => {
  detailBg.classList.add("hidden");
  openModal(detailBg.dataset.id);
});
document.getElementById("d-user-copy").addEventListener("click", () => {
  navigator.clipboard.writeText(document.getElementById("d-user").value).then(() => toast(i18n_t("app.toast.copied_user"), "ok"));
});
document.getElementById("d-pw-copy").addEventListener("click", () => {
  navigator.clipboard.writeText(document.getElementById("d-pw").value).then(() => toast(i18n_t("app.entry.copy_password"), "ok"));
});
document.getElementById("d-pw-show").addEventListener("click", () => {
  const el = document.getElementById("d-pw");
  el.type = el.type === "password" ? "text" : "password";
});
document.getElementById("d-url-open").addEventListener("click", () => {
  const u = document.getElementById("d-url").value;
  if (u) window.open(u.startsWith("http") ? u : "https://" + u, "_blank", "noopener");
});

// =====================================================================
// Edit / Add modal
// =====================================================================
const modalBg = document.getElementById("modal-bg");
function openModal(id) {
  state.editingId = id;
  const e = id ? state.vault.entries.find((x) => x.id === id) : null;
  document.getElementById("modal-title").textContent = id ? i18n_t("app.modal.title_edit") : i18n_t("app.modal.title_add");
  document.getElementById("m-site").value  = e?.site ?? "";
  document.getElementById("m-url").value   = e?.url ?? "";
  document.getElementById("m-user").value  = e?.user ?? "";
  document.getElementById("m-pw").value    = e?.pw ?? "";
  document.getElementById("m-pw").type     = "password";
  document.getElementById("m-notes").value = e?.notes ?? "";
  document.getElementById("m-error").classList.add("hidden");
  document.getElementById("m-delete").classList.toggle("hidden", !id);
  document.getElementById("m-csv-import-open")?.classList.toggle("hidden", !!id);
  resetTotpSection(e);
  renderStrength("m-strength", e?.pw ?? "");
  // Adapt the save button to the current credit state. If credits === 0 the
  // button becomes a i18n_t("app.button.buy_credits_emoji") CTA that redirects to /pricing.html
  // on click instead of attempting a save (which would 402).
  syncSaveButtonToCredits();
  modalBg.classList.remove("hidden");
  setTimeout(() => document.getElementById("m-site").focus(), 10);
}
document.getElementById("m-cancel").addEventListener("click", () => modalBg.classList.add("hidden"));
document.getElementById("m-pw").addEventListener("input", (e) => renderStrength("m-strength", e.target.value));
document.getElementById("m-pw-show").addEventListener("click", () => {
  const el = document.getElementById("m-pw");
  el.type = el.type === "password" ? "text" : "password";
});
document.getElementById("m-pw-gen").addEventListener("click", () => {
  const pw = generatePassword({ length: 20 });
  document.getElementById("m-pw").value = pw;
  document.getElementById("m-pw").type = "text";
  renderStrength("m-strength", pw);
});
document.getElementById("m-pw-copy").addEventListener("click", () => {
  navigator.clipboard.writeText(document.getElementById("m-pw").value).then(() => toast(i18n_t("app.entry.copy_password"), "ok"));
});

// =====================================================================
// TOTP（2段階認証コード）— docs/totp-spec.md（isTotpUiEnabled() のときだけ。2026-10-28 本番公開）
//   読み取った秘密キーは _totpPending にだけ置き、画面には出さない (入力欄も直後に空にする)。
//   保存時に wrapTotpSecretForEntry で Rust の TotpKey に渡して包み、entry.totp に入れる。
//   モーダルを開き直す / キャンセルすると捨てる。
// =====================================================================
let _totpPending = null;   // 読み取った otpauth（secret を含む）。保存か破棄まで
let _totpRemove = false;   // 登録済みの totp を保存時に外す
let _totpEditing = null;   // 編集中エントリの既存 totp（表示用。秘密キーは包まれたまま）

function _totpParamsText(t) {
  return i18n_t("app.totp.preview_params", {
    algorithm: t.algorithm ?? "SHA1", digits: t.digits ?? 6, period: t.period ?? 30,
  });
}

function renderTotpSection() {
  const registered = !!_totpEditing && !_totpRemove && !_totpPending;
  document.getElementById("m-totp-registered").classList.toggle("hidden", !registered);
  document.getElementById("m-totp-remove-note").classList.toggle("hidden", !(_totpRemove && !_totpPending));
  document.getElementById("m-totp-entry").classList.toggle("hidden", registered || !!_totpPending);
  document.getElementById("m-totp-preview").classList.toggle("hidden", !_totpPending);
}

function resetTotpSection(entry = null) {
  _totpPending = null;
  _totpRemove = false;
  _totpEditing = entry?.totp?.wrapped ? entry.totp : null;
  const section = document.getElementById("m-totp-section");
  if (!section) return;
  section.classList.toggle("hidden", !isTotpUiEnabled());
  document.getElementById("m-totp-input").value = "";
  for (const id of ["m-totp-issuer", "m-totp-account", "m-totp-params"]) {
    document.getElementById(id).textContent = "";
  }
  document.getElementById("m-totp-reg-issuer").textContent = _totpEditing?.issuer || "—";
  document.getElementById("m-totp-reg-account").textContent = _totpEditing?.account || "—";
  document.getElementById("m-totp-reg-params").textContent = _totpEditing ? _totpParamsText(_totpEditing) : "";
  renderTotpSection();
}

function clearTotpPending() {
  _totpPending = null;
  for (const id of ["m-totp-issuer", "m-totp-account", "m-totp-params"]) {
    document.getElementById(id).textContent = "";
  }
  renderTotpSection();
}

function applyTotpInput(text) {
  const r = parseTotpInput(text);
  document.getElementById("m-totp-input").value = "";
  // Google 認証システムの一括エクスポートは 1 件のエントリに入らないので、一括取り込みの画面で受ける
  if (!r.ok && r.error === "migration") {
    openTotpImport(text);
    return;
  }
  if (!r.ok) {
    _totpPending = null;
    toast(i18n_t(`app.totp.err_${r.error}`, { value: r.detail ?? "" }), "err");
    renderTotpSection();
    return;
  }
  _totpPending = r.value;
  document.getElementById("m-totp-issuer").textContent = r.value.issuer || "—";
  document.getElementById("m-totp-account").textContent = r.value.account || "—";
  document.getElementById("m-totp-params").textContent = _totpParamsText(r.value);
  renderTotpSection();
  toast(i18n_t("app.totp.toast_read"), "ok");
}

document.getElementById("m-totp-input")?.addEventListener("change", (e) => {
  if (e.target.value.trim()) applyTotpInput(e.target.value);
});
document.getElementById("m-totp-input")?.addEventListener("keydown", (e) => {
  if (e.key === "Enter" && e.target.value.trim()) {
    e.preventDefault();
    applyTotpInput(e.target.value);
  }
});
document.getElementById("m-totp-scan")?.addEventListener("click", () => openQrScanForTarget(null, applyTotpInput));
document.getElementById("m-totp-clear")?.addEventListener("click", clearTotpPending);
document.getElementById("m-totp-remove")?.addEventListener("click", () => {
  _totpRemove = true;
  renderTotpSection();
});
document.getElementById("m-cancel").addEventListener("click", () => resetTotpSection());
document.getElementById("m-totp-import-open")?.addEventListener("click", (e) => {
  e.preventDefault();
  openTotpImport();
});

// TOTP の一括取り込み（Google 認証システムの「アカウントをエクスポート」QR）— docs/totp-spec.md §5.1 / §6
//   読み取った秘密キーは _totpImport.items にだけ置き、画面には発行元・アカウントだけを出す。
//   「取り込む」で 1 件ずつ Rust で包み（AAD = 取り込み先のエントリ ID）、ドライブへの書き込みは
//   scheduleSave 1 回にまとめる。閉じたとき・取り込み終わったときに _totpImport ごと捨てる
//   （ロックは location.reload なので、そこでも消える）。
const totpImportBg = document.getElementById("totp-import-bg");
let _totpImport = null;   // { batches: Map<batchId, { size, seen:Set<index> }>, items: [] }

const _tiNorm = (s) => String(s ?? "").normalize("NFKC").toLowerCase().replace(/[^\p{L}\p{N}]+/gu, "");

function _tiHost(url) {
  const u = String(url ?? "").trim();
  if (!u) return "";
  try {
    return new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(u) ? u : "https://" + u).hostname.replace(/^www\./, "");
  } catch (_) {
    return "";
  }
}

// 発行元の名前が合う既存エントリ（2段階認証がまだ無いもの）。アカウントがユーザ名と一致するものを先に。
function _tiCandidates(v) {
  const iss = _tiNorm(v.issuer);
  if (iss.length < 2) return [];
  const acct = String(v.account ?? "").trim().toLowerCase();
  const out = [];
  for (const e of state.vault?.entries ?? []) {
    if (e.totp?.wrapped) continue;
    const site = _tiNorm(e.site);
    const host = _tiNorm(_tiHost(e.url));
    const hit = (site && (site.includes(iss) || (site.length >= 3 && iss.includes(site)))) || (host && host.includes(iss));
    if (!hit) continue;
    const user = String(e.user ?? "").trim().toLowerCase();
    out.push({ e, score: acct && user === acct ? 2 : (!acct || !user ? 1 : 0) });
  }
  out.sort((a, b) => b.score - a.score);
  return out.slice(0, 10);
}

// 同じ発行元・アカウントの2段階認証がすでに登録されているか（秘密キーは包まれているので名前で見る）
function _tiAlreadyRegistered(v) {
  const iss = String(v.issuer ?? "").trim().toLowerCase();
  const acct = String(v.account ?? "").trim().toLowerCase();
  if (!iss && !acct) return false;
  return (state.vault?.entries ?? []).some((e) =>
    e.totp?.wrapped &&
    String(e.totp.issuer ?? "").trim().toLowerCase() === iss &&
    String(e.totp.account ?? "").trim().toLowerCase() === acct);
}

function openTotpImport(initialText = null) {
  if (!isTotpUiEnabled()) return;
  if (state.readOnly || state.serviceDown) {
    toast(i18n_t("app.toast.readonly_drive"), "err");
    return;
  }
  modalBg.classList.add("hidden");
  resetTotpSection();
  _totpImport = { batches: new Map(), items: [] };
  document.getElementById("ti-input").value = "";
  document.getElementById("ti-error").classList.add("hidden");
  renderTotpImport();
  totpImportBg.classList.remove("hidden");
  if (initialText) addTotpImportInput(initialText);
}

function closeTotpImport() {
  _totpImport = null;
  document.getElementById("ti-input").value = "";
  document.getElementById("ti-list").innerHTML = "";
  totpImportBg.classList.add("hidden");
}

function addTotpImportInput(text) {
  document.getElementById("ti-input").value = "";
  document.getElementById("ti-error").classList.add("hidden");
  if (!_totpImport) return;
  let parsed;
  if (isMigrationInput(text)) {
    const r = parseMigrationInput(text);
    if (!r.ok) {
      toast(i18n_t(`app.totp_import.err_${r.error}`), "err");
      return;
    }
    // 何枚目まで読んだか（batch_id が無い古い書き出しは数えない）
    if (r.batch.id) {
      const key = String(r.batch.id);
      let b = _totpImport.batches.get(key);
      if (!b) {
        b = { size: r.batch.size, seen: new Set() };
        _totpImport.batches.set(key, b);
      }
      b.seen.add(r.batch.index);
    }
    parsed = r.items;
  } else {
    // 各サービスの QR（otpauth://）や秘密キーも 1 件として受ける
    const r = parseTotpInput(text);
    if (!r.ok) {
      toast(i18n_t(`app.totp.err_${r.error}`, { value: r.detail ?? "" }), "err");
      return;
    }
    parsed = [r];
  }

  const items = _totpImport.items;
  const usedTargets = new Set(items.filter((it) => it.ok && it.target !== "new").map((it) => it.target));
  let added = 0;
  for (const p of parsed) {
    const issuer = p.ok ? p.value.issuer : (p.issuer ?? "");
    const account = p.ok ? p.value.account : (p.account ?? "");
    // 同じ QR を読み直したときは足さない
    if (p.ok && items.some((it) => it.ok && it.value.secret === p.value.secret &&
        it.value.issuer === issuer && it.value.account === account)) continue;
    if (!p.ok) {
      if (items.some((it) => !it.ok && it.issuer === issuer && it.account === account && it.error === p.error)) continue;
      items.push({ ok: false, issuer, account, error: p.error, detail: p.detail ?? "" });
      added++;
      continue;
    }
    const dup = _tiAlreadyRegistered(p.value);
    const cands = _tiCandidates(p.value);
    const best = cands.find((c) => c.score >= 1 && !usedTargets.has(c.e.id));
    const target = !dup && best ? best.e.id : "new";
    if (target !== "new") usedTargets.add(target);
    items.push({ ok: true, value: p.value, checked: !dup, dup, target, candidates: cands.map((c) => c.e.id) });
    added++;
  }
  if (added === 0) toast(i18n_t("app.totp_import.toast_already_read"), "warn");
  else toast(i18n_t("app.totp_import.toast_read", { count: added }), "ok");
  renderTotpImport();
}

function renderTotpImport() {
  const list = document.getElementById("ti-list");
  const prog = document.getElementById("ti-progress");
  const btn = document.getElementById("ti-import");
  const items = _totpImport?.items ?? [];

  let done = 0;
  let total = 0;
  for (const b of _totpImport?.batches.values() ?? []) {
    done += b.seen.size;
    total += b.size;
  }
  if (total > 1) {
    prog.textContent = i18n_t("app.totp_import.batch_progress", { done, total }) +
      (done < total ? " " + i18n_t("app.totp_import.batch_remaining") : "");
    prog.style.color = done < total ? "#B45309" : "var(--muted)";
    prog.classList.remove("hidden");
  } else {
    prog.classList.add("hidden");
  }

  const entryName = (e) => (e.user ? `${e.site} (${e.user})` : e.site);
  list.innerHTML = items.map((it, i) => {
    const issuer = it.ok ? it.value.issuer : it.issuer;
    const account = it.ok ? it.value.account : it.account;
    const title = issuer
      ? `<strong>${escape(issuer)}</strong>${account ? " · " + escape(account) : ""}`
      : `<strong>${escape(account || i18n_t("app.totp_import.unnamed"))}</strong>`;
    if (!it.ok) {
      const reason = i18n_t(`app.totp.err_${it.error}`, { value: it.detail ?? "" });
      return `<div style="border:1px solid var(--line); border-radius:8px; padding:8px 10px; font-size:13px; opacity:0.75;">
        <div style="overflow-wrap:anywhere;">${title}</div>
        <div style="color:var(--red); font-size:12px; margin-top:4px;">${escape(i18n_t("app.totp_import.not_importable", { reason }))}</div>
      </div>`;
    }
    const opts = [`<option value="new"${it.target === "new" ? " selected" : ""}>${escape(i18n_t("app.totp_import.dest_new"))}</option>`];
    for (const id of it.candidates) {
      const e = state.vault?.entries.find((x) => x.id === id);
      if (!e) continue;
      opts.push(`<option value="${escape(id)}"${it.target === id ? " selected" : ""}>${escape(i18n_t("app.totp_import.dest_existing", { name: entryName(e) }))}</option>`);
    }
    return `<div style="border:1px solid var(--line); border-radius:8px; padding:8px 10px; font-size:13px;">
      <label style="display:flex; gap:8px; align-items:flex-start; margin:0; font-size:13px; font-weight:normal; color:inherit;">
        <input type="checkbox" data-ti-check="${i}"${it.checked ? " checked" : ""} style="margin-top:2px;" />
        <span style="flex:1; min-width:0; overflow-wrap:anywhere;">${title}${it.dup ? ` <span style="color:var(--muted); font-size:12px;">${escape(i18n_t("app.totp_import.already"))}</span>` : ""}</span>
      </label>
      <select data-ti-target="${i}" style="margin-top:6px; width:100%; padding:6px 8px; font-size:13px;"${it.checked ? "" : " disabled"}>${opts.join("")}</select>
    </div>`;
  }).join("");

  document.getElementById("ti-note").classList.toggle("hidden", items.length === 0);
  const n = items.filter((it) => it.ok && it.checked).length;
  btn.disabled = n === 0;
  btn.textContent = i18n_t("app.totp_import.btn_import", { count: n });
}

document.getElementById("ti-list")?.addEventListener("change", (e) => {
  const items = _totpImport?.items;
  if (!items) return;
  const c = e.target.closest("[data-ti-check]");
  if (c) {
    const it = items[Number(c.dataset.tiCheck)];
    if (it?.ok) it.checked = c.checked;
    renderTotpImport();
    return;
  }
  const sel = e.target.closest("[data-ti-target]");
  if (sel) {
    const it = items[Number(sel.dataset.tiTarget)];
    if (it?.ok) it.target = sel.value;
  }
});
document.getElementById("ti-input")?.addEventListener("change", (e) => {
  if (e.target.value.trim()) addTotpImportInput(e.target.value);
});
document.getElementById("ti-input")?.addEventListener("keydown", (e) => {
  if (e.key === "Enter" && e.target.value.trim()) {
    e.preventDefault();
    addTotpImportInput(e.target.value);
  }
});
document.getElementById("ti-scan")?.addEventListener("click", () => openQrScanForTarget(null, addTotpImportInput));
document.getElementById("ti-cancel")?.addEventListener("click", closeTotpImport);

document.getElementById("ti-import")?.addEventListener("click", async () => {
  const err = document.getElementById("ti-error");
  const btn = document.getElementById("ti-import");
  err.classList.add("hidden");
  if (!_totpImport || state.saving) return;
  const picked = _totpImport.items.filter((it) => it.ok && it.checked);
  if (picked.length === 0) return;
  if (state.credits === 0) {
    err.innerHTML = i18n_t("app.error.insufficient_credits_cta", { cta: purchaseCtaHtml() });
    err.classList.remove("hidden");
    return;
  }
  // 1 つのエントリに 2 件は付けられない
  const seen = new Set();
  for (const it of picked) {
    if (it.target === "new") continue;
    if (seen.has(it.target)) {
      const e = state.vault.entries.find((x) => x.id === it.target);
      err.textContent = i18n_t("app.totp_import.err_same_target", { name: e?.site ?? "" });
      err.classList.remove("hidden");
      return;
    }
    seen.add(it.target);
  }

  state.saving = true;
  btn.disabled = true;
  btn.innerHTML = `<span class="spin"></span> ${i18n_t("app.button.saving")}`;
  try {
    const now = new Date().toISOString();
    const entries = state.vault.entries.slice();
    for (const it of picked) {
      const v = it.value;
      const isNew = it.target === "new";
      const entryId = isNew ? newEntryId() : it.target;
      let w;
      try {
        w = await wrapTotpSecretForEntry(v.secret, entryId);
      } catch (e) {
        err.textContent = i18n_t("app.totp.err_wrap_failed", { reason: e?.message || String(e) });
        err.classList.remove("hidden");
        return;
      }
      const totp = {
        v: 1,
        issuer: v.issuer,
        account: v.account,
        algorithm: v.algorithm,
        digits: v.digits,
        period: v.period,
        wrapped: { iv: w.iv, ct: w.ct },
        k1Version: w.k1Version,
        createdAt: now,
      };
      if (isNew) {
        entries.push({
          id: entryId,
          site: v.issuer || v.account || i18n_t("app.totp_import.new_site_fallback"),
          url: "", user: v.account, pw: "", notes: "",
          createdAt: now, updatedAt: now,
          totp,
        });
      } else {
        const i = entries.findIndex((x) => x.id === entryId);
        if (i < 0 || entries[i].totp?.wrapped) throw new Error("import target changed");
        entries[i] = { ...entries[i], totp, updatedAt: now };
      }
    }

    // 保存前のサイズ確認（エントリ保存と同じ上限）
    const trialBytes = new TextEncoder().encode(JSON.stringify({ ...state.vault, entries, updatedAt: now })).length;
    if (trialBytes > VAULT_SIZE_BLOCK_BYTES) {
      err.innerHTML = i18n_t("app.error.drive_size_limit", { kb: (trialBytes/1024).toFixed(0), blockKb: (VAULT_SIZE_BLOCK_BYTES/1024).toFixed(0) }) +
        i18n_t("app.error.tidy_old_or_short_notes");
      err.classList.remove("hidden");
      return;
    }
    if (trialBytes > VAULT_SIZE_WARN_BYTES) {
      toast(i18n_t("app.toast.drive_size_warning", { kb: (trialBytes/1024).toFixed(0), blockKb: (VAULT_SIZE_BLOCK_BYTES/1024).toFixed(0) }), "warn", 6000);
    }

    state.vault.entries = entries;
    state.vault.updatedAt = now;
    scheduleSave(state.vault);
    toast(i18n_t("app.totp_import.toast_done", { count: picked.length }), "ok");
    closeTotpImport();
    renderList();
    refreshHeader();
  } catch (e) {
    showSaveError(err, e, i18n_t("app.error.save_failed"));
  } finally {
    state.saving = false;
    if (_totpImport) renderTotpImport();
  }
});

// =====================================================================
// CSV の一括取り込み（ほかのパスワード管理アプリの書き出し）— web/lib/csv-import.js
//   CSV はブラウザの中だけで読み、サーバーには何も送らない。読んだ行（パスワードと2段階認証の
//   秘密キーを含む）は _csvImport.items にだけ置き、一覧にはサイト名・ユーザー名・ホストだけを出す。
//   「取り込む」で全件を組み立て、2段階認証は 1 件ずつ Rust で包み（AAD = 新しいエントリ ID）、
//   サイズを確かめてから scheduleSave を 1 回だけ呼ぶ（何件あっても書き込みは 1 回）。
//   閉じたとき・取り込み終わったときに _csvImport ごと捨てる。
// =====================================================================
const csvImportBg = document.getElementById("csv-import-bg");
let _csvImport = null;   // { format, items: [] } | { done: { count, totp } }

// 重複を見る鍵: ホスト（URL が無ければサイト名）＋ユーザー名
const _ciUser = (u) => String(u ?? "").trim().toLowerCase();
const _ciSiteKey = (site, user) => "site:" + String(site ?? "").trim().toLowerCase() + "\n" + _ciUser(user);
function _ciKey(url, site, user) {
  const host = urlHost(url);
  return host ? host + "\n" + _ciUser(user) : _ciSiteKey(site, user);
}

function openCsvImport() {
  if (state.readOnly || state.serviceDown) {
    toast(i18n_t("app.toast.readonly_drive"), "err");
    return;
  }
  modalBg.classList.add("hidden");
  resetTotpSection();
  _csvImport = null;
  document.getElementById("ci-file").value = "";
  document.getElementById("ci-error").classList.add("hidden");
  renderCsvImport();
  csvImportBg.classList.remove("hidden");
}

function closeCsvImport() {
  _csvImport = null;
  document.getElementById("ci-file").value = "";
  document.getElementById("ci-list").innerHTML = "";
  csvImportBg.classList.add("hidden");
}

async function loadCsvImportFile(file) {
  const err = document.getElementById("ci-error");
  const fileInput = document.getElementById("ci-file");
  err.classList.add("hidden");
  _csvImport = null;
  const fail = (msg) => {
    fileInput.value = "";
    err.textContent = msg;
    err.classList.remove("hidden");
    renderCsvImport();
  };
  if (file.size > CSV_MAX_BYTES) return fail(i18n_t("app.csv_import.err_too_large", { mb: CSV_MAX_BYTES / 1024 / 1024 }));
  let bytes;
  try {
    bytes = await file.arrayBuffer();
  } catch (e) {
    return fail(i18n_t("app.csv_import.err_read_failed", { reason: e?.message || String(e) }));
  }
  // 選んだファイルの参照も持ち続けない（同じファイルを選び直したときも change が出るように）
  fileInput.value = "";
  // Safari の書き出し (zip) はそのまま選べる。中の Passwords.csv を取り出して読む
  const dec = await readCsvFileBytes(bytes);
  if (!dec.ok) return fail(i18n_t(`app.csv_import.err_${dec.error}`, { mb: CSV_MAX_BYTES / 1024 / 1024 }));
  const r = parsePasswordCsv(dec.text);
  if (!r.ok) return fail(i18n_t(`app.csv_import.err_${r.error}`, { line: r.line ?? "" }));
  _csvImport = { format: r.format, items: _csvImportRows(r.items) };
  renderCsvImport();
}

// 読んだ行を一覧の行にする（2段階認証の読み取り・重複の判定・既定のチェック）。
//   CSV と「パスワード」アプリからの直接の取り込み（_maybeApplyCxImport）で共通
function _csvImportRows(rawItems) {
  // 既存エントリは「ホスト＋ユーザー名」と「サイト名＋ユーザー名」の両方で引けるようにする
  const existing = new Set();
  for (const e of state.vault?.entries ?? []) {
    existing.add(_ciKey(e.url, e.site, e.user));
    existing.add(_ciSiteKey(e.site, e.user));
  }
  const seen = new Map();   // 鍵 → このファイルで見たパスワード
  return rawItems.map((it) => {
    const row = { ...it, checked: false };
    delete row.otp;
    if (row.error) return row;
    if (it.otp && isTotpUiEnabled()) {
      const t = parseTotpInput(it.otp);
      if (t.ok) {
        // 秘密キーだけの列（LastPass・Bitwarden）は発行元・アカウントが無いので、サイト名・ユーザー名で補う
        row.otpValue = { ...t.value, issuer: t.value.issuer || row.site, account: t.value.account || row.user };
      } else {
        row.otpError = t.error === "migration" ? "not_otpauth" : t.error;
        row.otpDetail = t.detail ?? "";
      }
    }
    const key = _ciKey(row.url, row.site, row.user);
    if (existing.has(key)) {
      row.dup = "existing";
    } else {
      const pws = seen.get(key) ?? new Set();
      if (pws.has(row.pw)) row.dup = "file";
      pws.add(row.pw);
      seen.set(key, pws);
    }
    // 登録済み・重複・アーカイブした項目は、既定ではチェックを外す
    row.checked = !row.dup && !row.archived;
    return row;
  });
}

function renderCsvImportCount() {
  const items = _csvImport?.items ?? [];
  const importable = items.filter((it) => !it.error);
  const n = importable.filter((it) => it.checked).length;
  const all = document.getElementById("ci-all");
  all.checked = importable.length > 0 && n === importable.length;
  all.indeterminate = n > 0 && n < importable.length;
  document.getElementById("ci-count").textContent = i18n_t("app.csv_import.selected_count", { selected: n, total: importable.length });
  const btn = document.getElementById("ci-import");
  btn.disabled = n === 0;
  if (!state.saving) btn.textContent = i18n_t("app.csv_import.btn_import", { count: n });
}

function renderCsvImport() {
  const done = _csvImport?.done;
  const items = _csvImport?.items ?? [];
  const loaded = !!_csvImport?.items;
  const direct = !!(_csvImport?.direct || done?.direct);
  const title = document.getElementById("ci-title");
  title.dataset.i18n = direct ? "app.csv_import.title_direct" : "app.csv_import.title";
  title.textContent = i18n_t(title.dataset.i18n);
  const passkeys = loaded ? _csvImport.passkeys ?? 0 : 0;
  document.getElementById("ci-passkeys").classList.toggle("hidden", !passkeys);
  document.getElementById("ci-passkeys").textContent = passkeys ? i18n_t("app.csv_import.passkeys_skipped", { count: passkeys }) : "";
  document.getElementById("ci-done-delete-csv").classList.toggle("hidden", direct);
  document.getElementById("ci-pick").classList.toggle("hidden", !!done || direct);
  document.getElementById("ci-done").classList.toggle("hidden", !done);
  document.getElementById("ci-summary").classList.toggle("hidden", !loaded);
  document.getElementById("ci-all-row").classList.toggle("hidden", !loaded || items.every((it) => it.error));
  document.getElementById("ci-note").classList.toggle("hidden", !loaded);
  document.getElementById("ci-cancel").classList.toggle("hidden", !!done);
  document.getElementById("ci-import").classList.toggle("hidden", !!done);
  document.getElementById("ci-close").classList.toggle("hidden", !done);

  if (done) {
    document.getElementById("ci-list").innerHTML = "";
    document.getElementById("ci-done-title").textContent = done.totp
      ? i18n_t("app.csv_import.done_title_totp", { count: done.count, totp: done.totp })
      : i18n_t("app.csv_import.done_title", { count: done.count });
    return;
  }

  if (loaded) {
    const skipped = items.filter((it) => it.error).length;
    const format = _csvImport.direct ? _cxFormatLabel(_csvImport.exporter) : i18n_t(`app.csv_import.format_${_csvImport.format}`);
    document.getElementById("ci-summary").textContent = skipped
      ? i18n_t("app.csv_import.summary_skipped", { format, count: items.length, skipped })
      : i18n_t("app.csv_import.summary", { format, count: items.length });
  }

  const muted = (text) => `<div style="color:var(--muted); font-size:12px; margin-top:2px;">${escape(text)}</div>`;
  document.getElementById("ci-list").innerHTML = items.map((it, i) => {
    const host = urlHost(it.url);
    const site = it.site || it.user || i18n_t("app.csv_import.unnamed");
    const title = `<strong>${escape(site)}</strong>${it.user && it.user !== site ? " · " + escape(it.user) : ""}`;
    const hostLine = host && host !== site.toLowerCase() ? muted(host) : "";
    if (it.error) {
      return `<div style="border:1px solid var(--line); border-radius:8px; padding:8px 10px; font-size:13px; opacity:0.75;">
        <div style="overflow-wrap:anywhere;">${title}</div>
        <div style="color:var(--red); font-size:12px; margin-top:4px;">${escape(i18n_t("app.csv_import.not_importable", { reason: i18n_t(`app.csv_import.reason_${it.error}`) }))}</div>
      </div>`;
    }
    const notes = [];
    if (it.dup === "existing") notes.push(muted(i18n_t("app.csv_import.already")));
    if (it.dup === "file") notes.push(muted(i18n_t("app.csv_import.dup_in_file")));
    if (it.archived) notes.push(muted(i18n_t("app.csv_import.archived")));
    if (it.otpValue) notes.push(muted(i18n_t("app.csv_import.has_totp")));
    if (it.otpError) {
      // otpauth でも秘密キーでもない値（Bitwarden の steam:// など）は、QR 向けの文言でなく CSV 向けに言い換える
      const reason = it.otpError === "not_otpauth"
        ? i18n_t("app.csv_import.totp_err_not_otpauth")
        : i18n_t(`app.totp.err_${it.otpError}`, { value: it.otpDetail ?? "" });
      notes.push(`<div style="color:#B45309; font-size:12px; margin-top:2px;">${escape(i18n_t("app.csv_import.totp_skipped", { reason }))}</div>`);
    }
    return `<div style="border:1px solid var(--line); border-radius:8px; padding:8px 10px; font-size:13px;">
      <label style="display:flex; gap:8px; align-items:flex-start; margin:0; font-size:13px; font-weight:normal; color:inherit;">
        <input type="checkbox" data-ci-check="${i}"${it.checked ? " checked" : ""} style="margin-top:2px;" />
        <span style="flex:1; min-width:0; overflow-wrap:anywhere;">${title}${hostLine}${notes.join("")}</span>
      </label>
    </div>`;
  }).join("");
  renderCsvImportCount();
}

document.getElementById("m-csv-import-open")?.addEventListener("click", (e) => {
  e.preventDefault();
  openCsvImport();
});
document.getElementById("list-empty-csv-import")?.addEventListener("click", openCsvImport);
document.getElementById("ci-file")?.addEventListener("change", (e) => {
  const file = e.target.files?.[0];
  if (file) loadCsvImportFile(file);
});
document.getElementById("ci-list")?.addEventListener("change", (e) => {
  const c = e.target.closest("[data-ci-check]");
  const it = c && _csvImport?.items?.[Number(c.dataset.ciCheck)];
  if (!it || it.error) return;
  it.checked = c.checked;
  renderCsvImportCount();
});
document.getElementById("ci-all")?.addEventListener("change", (e) => {
  if (!_csvImport?.items) return;
  for (const it of _csvImport.items) if (!it.error) it.checked = e.target.checked;
  renderCsvImport();
});
document.getElementById("ci-cancel")?.addEventListener("click", closeCsvImport);
document.getElementById("ci-close")?.addEventListener("click", closeCsvImport);

document.getElementById("ci-import")?.addEventListener("click", async () => {
  const err = document.getElementById("ci-error");
  const btn = document.getElementById("ci-import");
  err.classList.add("hidden");
  if (!_csvImport?.items || state.saving) return;
  const picked = _csvImport.items.filter((it) => !it.error && it.checked);
  if (picked.length === 0) return;
  // お試し枠を使い切った・登録前・利用上限のときは保存できない（エントリ保存と同じ判定）
  if (!state.canWrite) {
    try { await refreshHeader(); } catch {}
    if (!state.canWrite) {
      err.innerHTML = i18n_t(state.registrationPaid ? "app.error.insufficient_credits_cta" : "app.error.registration_required_cta",
        { cta: purchaseCtaHtml() });
      err.classList.remove("hidden");
      return;
    }
  }

  state.saving = true;
  btn.disabled = true;
  btn.innerHTML = `<span class="spin"></span> ${i18n_t("app.button.saving")}`;
  try {
    const now = new Date().toISOString();
    const entries = state.vault.entries.slice();
    let totpCount = 0;
    for (const it of picked) {
      const entryId = newEntryId();
      const entry = {
        id: entryId,
        site: it.site || it.user || i18n_t("app.csv_import.unnamed"),
        url: it.url, user: it.user, pw: it.pw, notes: it.notes,
        createdAt: now, updatedAt: now,
      };
      if (it.otpValue) {
        const v = it.otpValue;
        let w;
        try {
          w = await wrapTotpSecretForEntry(v.secret, entryId);
        } catch (e) {
          err.textContent = i18n_t("app.totp.err_wrap_failed", { reason: e?.message || String(e) });
          err.classList.remove("hidden");
          return;
        }
        entry.totp = {
          v: 1,
          issuer: v.issuer,
          account: v.account,
          algorithm: v.algorithm,
          digits: v.digits,
          period: v.period,
          wrapped: { iv: w.iv, ct: w.ct },
          k1Version: w.k1Version,
          createdAt: now,
        };
        totpCount++;
      }
      entries.push(entry);
    }

    // 保存前のサイズ確認（エントリ保存と同じ上限）。全件を足した後の大きさで見る
    const trialBytes = new TextEncoder().encode(JSON.stringify({ ...state.vault, entries, updatedAt: now })).length;
    if (trialBytes > VAULT_SIZE_BLOCK_BYTES) {
      err.innerHTML = i18n_t("app.error.drive_size_limit", { kb: (trialBytes/1024).toFixed(0), blockKb: (VAULT_SIZE_BLOCK_BYTES/1024).toFixed(0) }) +
        i18n_t("app.csv_import.err_size_hint");
      err.classList.remove("hidden");
      return;
    }
    if (trialBytes > VAULT_SIZE_WARN_BYTES) {
      toast(i18n_t("app.toast.drive_size_warning", { kb: (trialBytes/1024).toFixed(0), blockKb: (VAULT_SIZE_BLOCK_BYTES/1024).toFixed(0) }), "warn", 6000);
    }

    state.vault.entries = entries;
    state.vault.updatedAt = now;
    scheduleSave(state.vault);
    // 読んだ行（パスワード・秘密キー）はここで捨て、CSV を消すよう案内する画面にする
    _csvImport = { done: { count: picked.length, totp: totpCount, direct: !!_csvImport.direct } };
    toast(i18n_t("app.csv_import.toast_done", { count: picked.length }), "ok");
    renderList();
    refreshHeader();
  } catch (e) {
    showSaveError(err, e, i18n_t("app.error.save_failed"));
  } finally {
    state.saving = false;
    if (_csvImport) renderCsvImport();
  }
});

// =====================================================================
// iOS 26 の「パスワード」アプリなどから直接の取り込み（Credential Exchange、FIDO CXP/CXF）
//   「パスワード」→「データをほかのアプリに書き出す」→ Arpass で、iOS アプリ（App/CredentialExchangeImport.swift）が
//   window.__arpassCxImport に { v: 1, exporter: { rpId, name }, items: [{ site, url, user, pw, notes, otp, notLogin? }],
//   passkeys } を置いて "arpass-cx-import" を投げる。CSV のファイルを作らずに、同じ取り込み画面へ出す。
//   受け取ったらすぐ window から消し、_pendingCxImport にだけ置く。ロック中なら解錠まで持つ（_pendingAddEntry と同じ）。
//   パスキーは Arpass に保存先が無いので移さない（iOS 側で件数だけ数えて渡す）。
// =====================================================================
function _receiveCxImport() {
  const d = globalThis.__arpassCxImport;
  if (d === undefined) return;
  try { delete globalThis.__arpassCxImport; } catch { globalThis.__arpassCxImport = undefined; }
  if (!d || typeof d !== "object") return;
  if (d.error || !Array.isArray(d.items)) {
    _pendingCxImport = null;
    toast(i18n_t("app.csv_import.err_direct_failed"), "err", 6000);
    return;
  }
  const str = (v) => (typeof v === "string" ? v : "");
  // CSV の parsePasswordCsv と同じ形にそろえる（pw だけは前後の空白もそのまま）
  const items = d.items.map((o) => {
    const it = { site: str(o?.site).trim(), url: str(o?.url).trim(), user: str(o?.user).trim(), pw: str(o?.pw),
      notes: str(o?.notes).trim(), otp: str(o?.otp).trim() };
    if (!it.site) it.site = urlHost(it.url);
    if (o?.notLogin) it.error = "not_login";
    else if (!it.pw && !it.otp) it.error = "no_password";
    return it;
  });
  _pendingCxImport = {
    items,
    passkeys: Math.max(0, Math.floor(Number(d.passkeys) || 0)),
    exporter: { rpId: str(d.exporter?.rpId).trim().toLowerCase(), name: str(d.exporter?.name).trim() },
  };
  _maybeApplyCxImport();
}

function _maybeApplyCxImport() {
  if (!_pendingCxImport || !isUnlocked()) return;
  const data = _pendingCxImport;
  _pendingCxImport = null;
  openCsvImport();   // 読み取り専用・停止中ならトーストを出して開かない
  if (csvImportBg.classList.contains("hidden")) return;
  _csvImport = { format: "direct", direct: true, exporter: data.exporter, passkeys: data.passkeys, items: _csvImportRows(data.items) };
  renderCsvImport();
}

// 形式の表示。Apple の「パスワード」（書き出し元の RP ID が apple.com）以外は、書き出し元のアプリ名を出す
function _cxFormatLabel(exporter) {
  const rpId = exporter?.rpId ?? "";
  if (!exporter?.name || rpId === "apple.com" || rpId.endsWith(".apple.com")) return i18n_t("app.csv_import.format_apple_direct");
  return i18n_t("app.csv_import.format_direct", { name: exporter.name });
}

window.addEventListener("arpass-cx-import", _receiveCxImport);
_receiveCxImport();
// 辞書が読める前に開いたとき（iOS で「パスワード」から起動した直後）と、言語を切り替えたときに出し直す
onLangChange(() => { if (_csvImport && !csvImportBg.classList.contains("hidden")) renderCsvImport(); });

// 詳細画面のコード表示。1 秒ごとに残り秒数を更新し、周期が変わったときだけコードを計算し直す。
// コードの計算は毎回 Rust でほどいて捨てる（TotpKey handle はセッションに残さない）。
let _totpTicker = null;

function stopTotpTicker() {
  if (_totpTicker) {
    clearInterval(_totpTicker);
    _totpTicker = null;
  }
  const codeEl = document.getElementById("d-totp-code");
  if (codeEl) { codeEl.textContent = "··· ···"; codeEl.dataset.code = ""; }
}

function startTotpTicker(entry) {
  stopTotpTicker();
  const row = document.getElementById("d-totp-row");
  const show = isTotpUiEnabled() && !!entry?.totp?.wrapped;
  row.classList.toggle("hidden", !show);
  if (!show) return;
  const t = entry.totp;
  const period = t.period ?? 30;
  document.getElementById("d-totp-issuer").textContent = [t.issuer, t.account].filter(Boolean).join(" · ");
  let lastStep = -1;
  let failed = false;
  const tick = async () => {
    if (detailBg.classList.contains("hidden") || detailBg.dataset.id !== entry.id) {
      stopTotpTicker();
      return;
    }
    const now = Date.now();
    const codeEl = document.getElementById("d-totp-code");
    paintTotpRing(document.getElementById("d-totp-ring"), codeEl, period, now);
    const step = Math.floor(now / 1000 / period);
    if (step === lastStep || failed) return;
    lastStep = step;
    try {
      const code = await totpCodeForEntry(entry, now);
      codeEl.dataset.code = code;
      codeEl.textContent = formatTotpCode(code);
    } catch (e) {
      failed = true;
      codeEl.dataset.code = "";
      codeEl.textContent = "—";
      toast(i18n_t("app.totp.err_code_failed", { reason: e?.message || String(e) }), "err");
    }
  };
  tick();
  _totpTicker = setInterval(tick, 1000);
}

// コード（大きい数字）と 📋 のどちらを押してもコピー。押した時点のコードを計算し直す（周期の境目で古いコードを渡さない）
function copyDetailTotpCode() {
  const entry = state.vault?.entries.find((x) => x.id === detailBg.dataset.id);
  if (!entry?.totp?.wrapped || !document.getElementById("d-totp-code").dataset.code) return;
  totpCodeForEntry(entry, Date.now())
    .then((code) => navigator.clipboard.writeText(code))
    .then(() => toast(i18n_t("app.totp.toast_code_copied"), "ok"))
    .catch((e) => toast(i18n_t("app.totp.err_code_failed", { reason: e?.message || String(e) }), "err"));
}
document.getElementById("d-totp-copy")?.addEventListener("click", copyDetailTotpCode);
document.getElementById("d-totp-code")?.addEventListener("click", copyDetailTotpCode);
document.getElementById("d-close").addEventListener("click", stopTotpTicker);
document.getElementById("d-edit").addEventListener("click", stopTotpTicker);

// 2段階認証をほかの認証アプリへ移す (2026-11-05、docs/totp-spec.md §6)。
//   本人確認 (Passkey / YubiKey) のあとでだけ、秘密キーを Rust から Base32 で受け取って QR とキーで見せる。
//   見せている間も DOM にしか置かず、閉じる・2 分たつ・ロック (再読み込み) で消える。
let _totpExportTimer = null;

function closeTotpExport() {
  if (_totpExportTimer) { clearTimeout(_totpExportTimer); _totpExportTimer = null; }
  for (const id of ["te-who", "te-qr", "te-params", "te-key"]) {
    const el = document.getElementById(id);
    if (el) el.textContent = "";
  }
  document.getElementById("totp-export-bg")?.classList.add("hidden");
}

// 「Recovery を表示」と同じ本人確認。YubiKey モードは解錠と同じ経路 (iOS アプリはネイティブ) でタッチを求める
async function _reauthBeforeSecret() {
  // 本人確認だけなので、 返ってきた PRF の値は使わずにすぐ 0 で消す (2026-11-13)
  if (readMeta()?.mode === "hwkey") {
    (await hwkeyAuthenticateForUnlock())?.prfOutput?.fill(0);
    return;
  }
  const credIdHint = readMeta()?.credentialId ? b64uDecode(readMeta().credentialId) : null;
  (await authenticateWithPasskey(credIdHint))?.prfOutput?.fill(0);
}

async function openTotpExport(entry) {
  if (!entry?.totp?.wrapped) return;
  let secret;
  try {
    await _reauthBeforeSecret();
    secret = await exportTotpSecretForEntry(entry);
  } catch (e) {
    console.warn("[totp-export] failed:", e?.name, e?.message);
    toast(e?.name === "NotAllowedError"
      ? i18n_t("app.totp_export.err_cancelled")
      : i18n_t("app.totp_export.err_failed", { reason: e?.message || String(e) }), "err");
    return;
  }
  const t = entry.totp;
  document.getElementById("te-who").textContent = [t.issuer || entry.site, t.account || entry.user].filter(Boolean).join(" · ");
  document.getElementById("te-qr").innerHTML = generateOtpauthQrSvg(buildOtpauthUri(entry, secret));
  document.getElementById("te-params").textContent = _totpParamsText(t);
  document.getElementById("te-key").textContent = secret.replace(/(.{4})(?=.)/g, "$1 ");
  document.getElementById("totp-export-bg").classList.remove("hidden");
  if (_totpExportTimer) clearTimeout(_totpExportTimer);
  _totpExportTimer = setTimeout(closeTotpExport, 2 * 60_000);
}

document.getElementById("d-totp-export")?.addEventListener("click", (e) => {
  e.preventDefault();
  openTotpExport((state.vault?.entries || []).find((x) => x.id === detailBg.dataset.id));
});
document.getElementById("te-copy")?.addEventListener("click", () => {
  const key = (document.getElementById("te-key").textContent || "").replace(/\s+/g, "");
  if (!key) return;
  navigator.clipboard.writeText(key).then(() => toast(i18n_t("app.totp_export.toast_copied"), "ok"));
});
document.getElementById("te-close")?.addEventListener("click", closeTotpExport);

/**
 * If state.credits is known to be 0, swap the entry-modal save button into
 * a "buy credits" CTA so the user can't even attempt to save (the API
 * would return 402 anyway). The click handler below detects the same
 * condition and redirects without saving.
 *
 * Idempotent — safe to call after every refreshHeader().
 */
function syncSaveButtonToCredits() {
  const saveBtn = document.getElementById("m-save");
  if (!saveBtn) return;
  // Don't clobber the in-flight i18n_t("app.button.saving") spinner.
  if (state.saving) return;
  // Postpaid: サーバ判定 canWrite が false (お試し使い切り / 利用上限 / 凍結) の
  // 時だけ購入 CTA に切替。**お試し枠内 (canWrite=true) は未登録でも保存できる**。
  if (!state.canWrite) {
    saveBtn.textContent = state.registrationPaid
      ? i18n_t("app.button.pay_usage_emoji")
      : i18n_t("app.button.register_emoji");
    saveBtn.dataset.purchaseMode = "1";
    saveBtn.title = state.registrationPaid
      ? i18n_t("app.toast.usage_limit_click_pay")
      : i18n_t("app.toast.registration_required_click");
  } else {
    // Phase 6.7-8: header の「未保存」badge と区別するため、modal ボタンは
    // 文脈ごとに「追加」(新規) / 「更新」(編集) を表示する。
    saveBtn.textContent = state.editingId
      ? i18n_t("app.modal.btn_update")
      : i18n_t("app.modal.btn_add");
    delete saveBtn.dataset.purchaseMode;
    saveBtn.removeAttribute("title");
  }
  // records (ファイル) modal の保存ボタンも同じ状態に同期する
  const recBtn = document.getElementById("records-modal-save");
  if (recBtn) {
    if (!state.canWrite) {
      recBtn.textContent = state.registrationPaid
        ? i18n_t("app.button.pay_usage_emoji")
        : i18n_t("app.button.register_emoji");
      recBtn.dataset.purchaseMode = "1";
    } else {
      recBtn.textContent = i18n_t("app.records.btn_save");
      delete recBtn.dataset.purchaseMode;
    }
  }
}

/**
 * Render an inline i18n_t("app.button.buy_credits") link inside an error element. Centralises
 * the styling so the same affordance appears everywhere a 402 surfaces.
 */
function purchaseCtaHtml() {
  // Phase 6.7-5: inline onclick は CSP で blocked。data-action で event delegation。
  return `<a href="#" data-action="open-purchase-modal" style="color:#fbbf24; text-decoration:underline; font-weight:600;">
             ${i18n_t("app.misc.purchase_with_arrow")}
           </a>`;
}

/**
 * Display an error from any vault-write path (saveVault, changePassword,
 * rotatePasskey, …) into a target element. If the error is a 402
 * (insufficient_credits), the message includes a clickable purchase CTA
 * and the cached state.credits is refreshed from the server-reported
 * value so the rest of the UI (header, save buttons) catches up
 * immediately.
 *
 * Falls back to plain text for any other error.
 *
 * @param {Element} el  An element to render the message into; class
 *                      .hidden is removed.
 * @param {Error}   e   The error thrown by saveVault / changePassword / etc.
 * @param {string}  prefix Optional Japanese prefix like i18n_t("app.error.save_failed").
 */
function showSaveError(el, e, prefix = i18n_t("app.error.failed")) {
  if (!el) return;
  if (e?.code === "registration_required") {
    // Postpaid: 登録料未払い。登録 CTA を出す。
    _absorbPostpaidAccount(e?.account);
    el.innerHTML = i18n_t("app.error.registration_required_cta", { cta: purchaseCtaHtml() });
  } else if (e?.code === "insufficient_credits") {
    // Postpaid: ご利用額が上限到達 (旧: 残高不足)。402 response は sanitized account 同梱。
    _absorbPostpaidAccount(e?.account);
    el.innerHTML = i18n_t("app.error.insufficient_credits_cta", { cta: purchaseCtaHtml() });
  } else if (e?.code === "vault_frozen") {
    // Triggered when a Stripe dispute (chargeback) is open against this
    // vault, or when support has manually frozen it. Reads still work, but
    // new writes are blocked until the case is resolved.
    el.innerHTML =
      i18n_t("app.error.drive_frozen_contact_support") +
      i18n_t("app.error.frozen_chargeback_note");
  } else if (e?.code === "version_conflict") {
    // Optimistic concurrency: another device wrote between our last
    // load and this save. Surfacing as a hard error + re-lock CTA is
    // safer than auto-merging, which could clobber field-level edits.
    el.innerHTML =
      i18n_t("app.error.concurrent_update") + " " +
      i18n_t("app.error.save_blocked_old_data") +
      `<br><br><a href="#" id="conflict-relock-link" ` + `style="color:#fbbf24; text-decoration:underline; font-weight:600;">` +
      i18n_t("app.label.unlock_again_link");
    setTimeout(() => {
      const a = document.getElementById("conflict-relock-link");
      if (a) {
        a.addEventListener("click", (ev) => {
          ev.preventDefault();
          // Reset in-memory state and route back to unlock screen.
          state.password = null;
          state.vault = null;
          state.latestTxId = null;
          showView("unlock");
        });
      }
    }, 0);
  } else if (e?.code === "qu_epoch_failed") {
    // 素早い解錠 (設計書 §3.6): マスターの変更 / Recovery の再発行の前に、 すべての端末の「マスターなしで開く」を
    //   外せなかった。 古い blob が古い版を開けてしまうので、 先へ進まずに止めた。
    el.textContent = i18n_t("app.qu.err_epoch_failed");
  } else if (e?.code === "passkey_wrong_credential") {
    el.textContent = i18n_t("app.error.passkey_wrong_credential");
  } else if (e?.code === "hwkey_not_security_key") {
    el.textContent = i18n_t("app.error.hwkey_not_security_key");
  } else if (e?.code === "free_pool_unavailable") {
    // Phase 6.7-4: Free wallet pool 一時枯渇 (運営 topup 待ち)。
    el.innerHTML = i18n_t("app.error.free_pool_unavailable_html", { cta: purchaseCtaHtml() });
  } else if (e?.code === "private_pool_unavailable") {
    // Phase 6.7-2: Private wallet pool 一時枯渇 (Mega user 専用 wallet 在庫切れ)。
    el.innerHTML = i18n_t("app.error.private_pool_unavailable_html");
  } else if (e?.code === "migrated") {
    // Another device re-issued the Recovery Secret. Our identity is now
    // pointing at a dead vault id; we cannot write anywhere until we
    // re-register this device against the new vault id with the new
    // Recovery Secret.
    el.innerHTML =
      i18n_t("app.error.drive_migrated_new_recovery") +
      `<a href="#" id="migrated-restore-link" ` + `style="color:#fbbf24; text-decoration:underline; font-weight:600;">` +
      i18n_t("app.label.reregister_with_new_recovery_link");
    // Defer the listener attach so the element is in the DOM.
    setTimeout(() => {
      const a = document.getElementById("migrated-restore-link");
      if (a) {
        a.addEventListener("click", (ev) => {
          ev.preventDefault();
          showView("restore");
        });
      }
    }, 0);
  } else {
    el.textContent = `${prefix}: ${e?.message ?? String(e)}`;
  }
  el.classList.remove("hidden");
}

/**
 * Same idea but for paths that surface errors via toast() instead of an
 * inline element. Toasts can't render HTML safely, so for the 402 case we
 * fire a plain-language toast and additionally jump to /pricing.html
 * after a short pause so the user sees the reason before the redirect.
 */
/**
 * Postpaid: 402 response 同梱の sanitized account を state に反映する共通処理。
 */
function _absorbPostpaidAccount(account) {
  if (!account || typeof account !== "object") return;
  if (typeof account.estimatedWrites === "number") state.credits = account.estimatedWrites;
  if (typeof account.perWriteUsd === "number") state.perWriteUsd = account.perWriteUsd;
  if (typeof account.perWriteUsdBase === "number") state.perWriteUsdBase = account.perWriteUsdBase;
  if (typeof account.jpyPerUsd === "number" && account.jpyPerUsd > 0) state.jpyPerUsd = account.jpyPerUsd;
  if (typeof account.owedUsdMicro === "number") state.owedUsdMicro = account.owedUsdMicro;
  if (typeof account.owedJpyApprox === "number") state.owedJpyApprox = account.owedJpyApprox;
  if (typeof account.stopLimitJpy === "number") state.stopLimitJpy = account.stopLimitJpy;
  state.registrationPaid = !!account.registrationPaid;
  if (account.canWrite !== undefined) state.canWrite = account.canWrite !== false;
  if (account.writeBlockedReason !== undefined) state.writeBlockedReason = account.writeBlockedReason;
  refreshHeader().catch(() => {});
}

function toastSaveError(e, prefix = i18n_t("app.error.failed")) {
  if (e?.code === "registration_required") {
    _absorbPostpaidAccount(e?.account);
    toast(i18n_t("app.toast.registration_required"), "err");
    setTimeout(() => { window.openPurchasePackModal?.(); }, 1800);
  } else if (e?.code === "insufficient_credits") {
    _absorbPostpaidAccount(e?.account);
    toast(i18n_t("app.toast.balance_insufficient"), "err");
    setTimeout(() => { window.openPurchasePackModal?.(); }, 1800);
  } else if (e?.code === "version_conflict") {
    // Phase 5.3: 別端末で更新があった → 上書きを防ぐためロック解除し直しを促す。
    toast(i18n_t("app.error.drive_updated_other_relock"), "err", 8000);
    setTimeout(() => {
      state.password = null;
      state.vault = null;
      state.latestTxId = null;
      showView("unlock");
    }, 2000);
  } else if (e?.code === "free_pool_unavailable") {
    // Phase 6.7-4: Free 枠一時枯渇 (Standard fallback せず 503)
    toast(i18n_t("app.toast.free_pool_unavailable"), "err", 8000);
  } else if (e?.code === "private_pool_unavailable") {
    // Phase 6.7-2: Private warm pool 一時枯渇
    toast(i18n_t("app.toast.private_pool_unavailable"), "err", 8000);
  } else {
    toast(`${prefix}: ${e?.message ?? String(e)}`, "err");
  }
}

document.getElementById("m-save").addEventListener("click", async () => {
  const saveBtn = document.getElementById("m-save");
  // If we're showing the "buy credits" CTA, refresh credits first (= Stripe 完了済の
  //   credit を取りこぼさない)。 まだ 0 なら purchase modal、 そうでなければ保存に進む。
  if (saveBtn.dataset.purchaseMode) {
    try { await refreshHeader(); } catch {}
    // refreshHeader 内で syncSaveButtonToCredits が呼ばれ、 credit が反映されれば
    //   purchaseMode dataset は削除される。 再判定。
    if (saveBtn.dataset.purchaseMode) {
      window.openPurchasePackModal?.();
      return;
    }
    // credit が更新されたので、 そのまま続行 (= 「💰購入」が「追加」に変わったので保存)
  }

  const site  = document.getElementById("m-site").value.trim();
  const url   = document.getElementById("m-url").value.trim();
  const user  = document.getElementById("m-user").value.trim();
  const pw    = document.getElementById("m-pw").value;
  const notes = document.getElementById("m-notes").value;
  const err   = document.getElementById("m-error");

  if (!site) {
    err.textContent = i18n_t("app.error.required_site");
    err.classList.remove("hidden");
    return;
  }

  // Phase 5.3-Z: マスターパスワード 使い回し検出
  // Arpass の 2-of-3 設計上、Master 単独漏洩は無害だが、マスターパスワード + Recovery
  // の組み合わせで vault 解読される。マスターパスワードを他サイトと使い回すと、
  // そのサイトが漏洩した時点で「Master が第三者の手に」+「Recovery 紙が
  // どこかに保管」= 解読リスクが現実化する。ユーザーに明確警告する。
  if (state.password && pw && pw === state.password) {
    const proceed = confirm(
      i18n_t("app.confirm.master_match_warn_intro") +
      i18n_t("app.confirm.master_reuse_intro") +
      i18n_t("app.confirm.master_reuse_li_1") +
      i18n_t("app.confirm.master_reuse_li_2") +
      i18n_t("app.confirm.master_reuse_warning_save_q") +
      i18n_t("app.confirm.master_reuse_recommend")
    );
    if (!proceed) {
      err.innerHTML = i18n_t("app.toast.save_canceled_master_match");
      err.classList.remove("hidden");
      return;
    }
  }

  if (state.saving) return;

  // Phase 5.3: 保存前 vault サイズチェック。エントリ追加/更新後の JSON サイズで
  // 判定する。 server cap 384 KB を base64 + outer encryption の overhead 込みで
  // 逆算すると plaintext ~110 KB が安全な上限。
  {
    const now = new Date().toISOString();
    const trial = JSON.parse(JSON.stringify(state.vault));
    if (state.editingId) {
      const i = trial.entries.findIndex((x) => x.id === state.editingId);
      if (i >= 0) trial.entries[i] = { ...trial.entries[i], site, url, user, pw, notes, updatedAt: now };
    } else {
      trial.entries.push({ id: newEntryId(), site, url, user, pw, notes, createdAt: now, updatedAt: now });
    }
    trial.updatedAt = now;
    const trialBytes = new TextEncoder().encode(JSON.stringify(trial)).length;
    if (trialBytes > VAULT_SIZE_BLOCK_BYTES) {
      err.innerHTML = i18n_t("app.error.drive_size_limit", { kb: (trialBytes/1024).toFixed(0), blockKb: (VAULT_SIZE_BLOCK_BYTES/1024).toFixed(0) }) +
        i18n_t("app.error.tidy_old_or_short_notes") +
        i18n_t("app.error.file_attach_phase6_note");
      err.classList.remove("hidden");
      return;
    }
    if (trialBytes > VAULT_SIZE_WARN_BYTES) {
      // 警告は toast で出して保存は続行 (ブロックではない)
      toast(i18n_t("app.toast.drive_size_warning", { kb: (trialBytes/1024).toFixed(0), blockKb: (VAULT_SIZE_BLOCK_BYTES/1024).toFixed(0) }), "warn", 6000);
    }
  }

  state.saving = true;
  saveBtn.disabled = true;
  saveBtn.innerHTML = `<span class="spin"></span> ${i18n_t("app.button.saving")}`;

  try {
    const now = new Date().toISOString();
    const entryId = state.editingId || newEntryId();
    // TOTP: 読み取った秘密キーを Rust で包む (AAD = entryId)。包めなければエントリごと保存しない。
    //   undefined = 変更なし / null = 外す / object = 新しく設定
    let totpField;
    if (isTotpUiEnabled()) {
      if (_totpPending) {
        try {
          const w = await wrapTotpSecretForEntry(_totpPending.secret, entryId);
          totpField = {
            v: 1,
            issuer: _totpPending.issuer,
            account: _totpPending.account,
            algorithm: _totpPending.algorithm,
            digits: _totpPending.digits,
            period: _totpPending.period,
            wrapped: { iv: w.iv, ct: w.ct },
            k1Version: w.k1Version,
            createdAt: now,
          };
        } catch (e) {
          err.textContent = i18n_t("app.totp.err_wrap_failed", { reason: e?.message || String(e) });
          err.classList.remove("hidden");
          return;
        }
      } else if (_totpRemove) {
        totpField = null;
      }
    }
    if (state.editingId) {
      const i = state.vault.entries.findIndex((x) => x.id === state.editingId);
      const next = { ...state.vault.entries[i], site, url, user, pw, notes, updatedAt: now };
      if (totpField === null) delete next.totp;
      else if (totpField) next.totp = totpField;
      state.vault.entries[i] = next;
    } else {
      const next = { id: entryId, site, url, user, pw, notes, createdAt: now, updatedAt: now };
      if (totpField) next.totp = totpField;
      state.vault.entries.push(next);
    }
    _totpPending = null;
    _totpRemove = false;
    _totpEditing = null;
    state.vault.updatedAt = now;
    // Phase 6.7: 即時 saveVault → debounced scheduleSave。
    // 連続編集を 30 秒の窓で 1 write に bundle する (~5x コスト削減)。
    // 実際の書込は header の status badge で進捗表示。
    scheduleSave(state.vault);
    toast(i18n_t("app.toast.entry_change_recorded"), "ok");
    modalBg.classList.add("hidden");
    renderList();
    refreshHeader();
  } catch (e) {
    showSaveError(err, e, i18n_t("app.error.save_failed"));
  } finally {
    state.saving = false;
    saveBtn.disabled = false;
    // Restore button text appropriate to the current credit state.
    // Phase 6.7-8: syncSaveButtonToCredits が editingId 文脈を見て「追加/更新」を設定する。
    syncSaveButtonToCredits();
  }
});

document.getElementById("m-delete").addEventListener("click", async () => {
  if (!state.editingId) return;
  // Even deletion costs 1 credit (it's another vault write). If the user is
  // out of credits, deletion can't be persisted — bounce them to pricing.
  if (state.credits === 0) {
    document.getElementById("m-error").innerHTML =
      i18n_t("app.error.no_credits_for_delete_cta", { cta: purchaseCtaHtml() });
    document.getElementById("m-error").classList.remove("hidden");
    return;
  }
  if (!confirm(i18n_t("app.confirm.delete_entry"))) return;
  state.vault.entries = state.vault.entries.filter((x) => x.id !== state.editingId);
  state.vault.updatedAt = new Date().toISOString();
  const saveBtn = document.getElementById("m-delete");
  saveBtn.disabled = true;
  saveBtn.textContent = i18n_t("app.button.deleting_progress");
  try {
    // Phase 6.7: 削除も debounce で bundle
    scheduleSave(state.vault);
    toast(i18n_t("app.toast.entry_deleted_recorded"), "ok");
    modalBg.classList.add("hidden");
    renderList();
    refreshHeader();
  } catch (e) {
    showSaveError(document.getElementById("m-error"), e, i18n_t("app.error.delete_failed"));
  } finally {
    saveBtn.disabled = false;
    saveBtn.textContent = i18n_t("common.delete");
  }
});

// Close modals on backdrop click
modalBg.addEventListener("click", (e) => { if (e.target === modalBg) modalBg.classList.add("hidden"); });
detailBg.addEventListener("click", (e) => { if (e.target === detailBg) detailBg.classList.add("hidden"); });

// =====================================================================
// Header — show vault id + credit balance
// =====================================================================
// 2026-07-12: balance (10s timeout) が失敗したままだと header の利用額行が
//   出っぱなしで空になるため、失敗時は 15 秒間隔で数回再試行する。
//   遅い回線でも接続が温まれば 2 回目以降は数秒で返る。
function refreshHeaderWithRetry(attempts = 5) {
  refreshHeader().catch(() => {
    if (attempts > 0) setTimeout(() => refreshHeaderWithRetry(attempts - 1), 15_000);
  });
}

async function refreshHeader() {
  const identity = readClientIdentity();
  const el = document.getElementById("header-account");
  if (!identity) { el.textContent = ""; return; }
  try {
    const s = await fetchVaultStatus();
    if (s.ok) {
      // Mirror credits into client-side state so other UI surfaces (modal
      // save button, error handlers) can read it without a refetch.
      // Phase 6.8: credits 等 = estimatedWrites; perWriteUsd / arUsd は新規フィールド
      state.credits = s.credits;
      if (typeof s.balanceUsdMicro === "number") state.balanceUsdMicro = s.balanceUsdMicro;
      if (typeof s.perWriteUsd === "number") state.perWriteUsd = s.perWriteUsd;
    if (typeof s.perWriteUsdBase === "number") state.perWriteUsdBase = s.perWriteUsdBase;
    if (typeof s.jpyPerUsd === "number" && s.jpyPerUsd > 0) state.jpyPerUsd = s.jpyPerUsd;
      if (typeof s.arUsd === "number") state.arUsd = s.arUsd;
      // Postpaid: 利用額・上限・書込可否
      if (typeof s.owedUsdMicro === "number") state.owedUsdMicro = s.owedUsdMicro;
      if (typeof s.owedJpyApprox === "number") state.owedJpyApprox = s.owedJpyApprox;
      if (typeof s.stopLimitJpy === "number") state.stopLimitJpy = s.stopLimitJpy;
      state.registrationPaid = !!s.registrationPaid;
      state.canWrite = s.canWrite !== false;
      state.writeBlockedReason = s.writeBlockedReason ?? null;
      state.trialUsageUsdMicro = (typeof s.trialUsageUsdMicro === "number") ? s.trialUsageUsdMicro : null;
      state.tier = s.tier ?? state.tier ?? null;
      state.corpEmployee = !!s.corpBilling;
      state.corpSubscriptionActive = !!s.corpSubscriptionActive;
      state.corpMonthUsageUsdMicro = (typeof s.corpMonthUsageUsdMicro === "number") ? s.corpMonthUsageUsdMicro : null;
      state.corpIncludedJpy = (typeof s.corpIncludedJpy === "number") ? s.corpIncludedJpy : null;
      // Detect vault lifecycle changes (migration / freeze) — server now
      // exposes these in the per-vault status response. If this device is
      // still pointing at a migrated old vault, surface a banner so the
      // user knows to re-restore with the new Recovery Secret instead of
      // staring at increasingly stale data.
      renderLifecycleBanner({
        migratedTo: s.migratedTo ?? null,
        frozen: !!s.frozen,
        frozenReason: s.frozenReason ?? null,
      });
      // Phase 7.4: header を 3 領域に分割描画。
      //   行1 (#header-support-id): サポート用 ID
      //   行2 (#header-account)   : 保存状態 / TX  (+ 保存 badge は JS で append)
      //   行3 (#header-balance)   : 残高 + 単価
      // 撤去: 算法アイコン (🔐) / 書込回数 (📝) / 容量 % (📦)
      //   — 一般ユーザに意味が伝わらず、 日常操作で不要。 サポート ID も含め
      //     詳細は設定画面で確認できる想定。
      const txStatusHtml = state.latestTxId ? renderTxStatusHtml(state.latestTxId) : "";
      el.innerHTML = txStatusHtml;

      // 行1 中央: サポート用 ID (= publicKeyHash の先頭 8 文字)
      const supportEl = document.getElementById("header-support-id");
      if (supportEl) {
        const pkh = identity.publicKeyHash || "";
        supportEl.innerHTML = pkh
          ? `<span aria-hidden="true">🆔</span><code title="${i18n_t("app.settings.support_id_title")}: ${pkh}">${pkh.slice(0, 8)}…</code>`
          : "";
      }

      // 行3: ご利用額 + 単価 (postpaid — 「残高」表示は廃止)
      const balanceEl = document.getElementById("header-balance");
      if (balanceEl) {
        balanceEl.innerHTML = renderUsageHtml();
      }
      if (state.latestTxId) scheduleTxStatusPoll(state.latestTxId);
      // Reflect any current open modal's save button to the latest balance.
      syncSaveButtonToCredits();
    }
  } catch {}
}

/**
 * Render (or hide) the lifecycle banner shown above the vault view when
 * this device's vault id has been migrated to a new one (Recovery
 * re-issued elsewhere) or frozen (chargeback dispute pending). Idempotent
 * — safe to call on every header refresh.
 */
function renderLifecycleBanner({ migratedTo, frozen, frozenReason }) {
  const host = document.getElementById("lifecycle-banner");
  if (!host) return;
  // Mirror the lifecycle state into state.readOnly so the rest of the UI
  // (add button, modal save/delete) can preemptively disable edits.
  state.readOnly = !!migratedTo || !!frozen;
  syncReadOnlyState();
  if (migratedTo) {
    host.innerHTML = `
      <div style="background: #FEF3C7; border-left: 4px solid #F59E0B; padding: 14px 18px; border-radius: 6px; margin-bottom: 16px; font-size: 14px; line-height: 1.7;">
        ${i18n_t("app.banner.migrated_html")}
        <details style="margin-top: 10px; padding: 8px 12px; background: white; border-radius: 6px;">
          <summary style="cursor: pointer; color: #92400E; font-weight: 600; font-size: 13px;">
            ${i18n_t("app.banner.migrated_summary")}
          </summary>
          <div style="padding: 10px 0 4px; font-size: 13px; color: #1E293B; line-height: 1.7;">
            <div style="background: #FEE2E2; border-left: 3px solid #DC2626; padding: 8px 12px; border-radius: 4px; margin-bottom: 10px; color: #991B1B;">
              ${i18n_t("app.banner.migrated_warn_html")}
            </div>
            <a href="#" id="banner-go-restore" style="display: inline-block; background: #F59E0B; color: #1E293B; padding: 6px 12px; border-radius: 4px; text-decoration: none; font-weight: 600; font-size: 13px;">
              ${i18n_t("app.banner.migrated_btn_reregister")}
            </a>
          </div>
        </details>
      </div>
    `;
    host.classList.remove("hidden");
    const btn = document.getElementById("banner-go-restore");
    if (btn) {
      btn.addEventListener("click", (ev) => {
        ev.preventDefault();
        // Drop into the existing restore-on-new-device flow. The user
        // will type the NEW Recovery Secret which derives a different
        // vault id, so localStorage's old identity is overwritten.
        showView("restore");
      });
    }
  } else if (frozen) {
    host.innerHTML = `
      <div style="background: #FEE2E2; border-left: 4px solid #DC2626; padding: 14px 18px; border-radius: 6px; margin-bottom: 16px; font-size: 14px; line-height: 1.7; color: #1E293B;">
        ${i18n_t("app.banner.frozen_html", { reason: frozenReason ? i18n_t("app.banner.frozen_reason", { reason: escape(frozenReason) }) : "" })}
      </div>
    `;
    host.classList.remove("hidden");
  } else {
    host.innerHTML = "";
    host.classList.add("hidden");
  }
}

/**
 * Header pill for the balance. Phase 7.0w-AN: 通貨額表示に変更。
 *   - ja: ¥{int}  (固定 JPY_PER_USD=154 換算、view-only)
 *   - en/他: ${X.XX}
 * estimatedWrites は perWriteUsd の変動で揺らぐ (毎回 ±数回) ので、安定した
 * 残高表示を優先する。Stripe 課金は ja=jpy / 他=usd で実通貨整合。
 *
 * Color-codes:
 *   • 残高 0 → red, "購入する" CTA inline
 *   • 残高あり&推定回数 ≤ LOW_CREDIT_WARN → orange, "追加購入" CTA
 *   • それ以外 → muted purple, plain currency + 本日の per-write 価格 subscript
 *
 * @param {number|null} balanceUsdMicro - USD balance × 1e6
 * @param {number} credits - estimatedWrites (色判定用の参考値)
 */
function renderUsageHtml() {
  // Postpaid (docs/postpaid-billing-design.md §2.3):
  //   「今月のご利用額 ¥X」— 使った分だけ増えていく表示。マイナス値・「残高」
  //   という語・「残り◯回」型の残数表示は使わない (回数券=数量型前払式の外観回避)。
  //
  // Color-codes:
  //   • 未登録 (registration_required) → red, 「登録して利用開始」CTA
  //   • 書込停止 (owed ≥ limit)        → red, 「お支払い」CTA
  //   • 利用額が上限の 6 割超          → orange, 「お支払い」CTA
  //   • それ以外                       → muted purple, 利用額 + 単価 subscript
  // 表示する金額の選択 (2026-07-09 法人表示を 1 本化 — ユーザー指定のモデル):
  //   お試し中 → 参考額 (請求されない)
  //   法人契約中 → 「今月のご利用額」= 枠内利用 + 超過 (単一の正しい金額)。
  //                月替わりで枠内分 (≤¥1,000) は自動リセット、超過分だけ翌月に残る。
  //                お支払いできるのは超過分 (owed) のみ — 台帳側で既に強制されている。
  //   それ以外 → 未払 (ご利用額)
  const isTrialDisplay = !state.registrationPaid && (typeof state.trialUsageUsdMicro === "number");
  const isCorpDisplay = !isTrialDisplay && state.corpSubscriptionActive;
  const JPY_RATE_HDR = 154;
  const corpIncludedMicro = (typeof state.corpIncludedJpy === "number")
    ? Math.round(state.corpIncludedJpy / JPY_RATE_HDR * 1_000_000) : 0;
  const corpDisplayMicro = ((typeof state.owedUsdMicro === "number") ? state.owedUsdMicro : 0)
    + Math.min((typeof state.corpMonthUsageUsdMicro === "number") ? state.corpMonthUsageUsdMicro : 0, corpIncludedMicro);
  const owedUsdMicro = isTrialDisplay
    ? state.trialUsageUsdMicro
    : (isCorpDisplay
        ? corpDisplayMicro
        : ((typeof state.owedUsdMicro === "number") ? state.owedUsdMicro : 0));
  const owedUsd = owedUsdMicro / 1_000_000;
  const limitJpy = (typeof state.stopLimitJpy === "number") ? state.stopLimitJpy : 500;
  const JPY_PER_USD = _jpyPerUsd();
  const owedJpy = owedUsd * JPY_PER_USD;

  let color = "var(--accent)";
  let cta = "";
  let title = i18n_t("app.label.usage_click_to_pay");

  if (!state.registrationPaid) {
    // 無償お試し枠内 (canWrite=true) は黄色の案内、使い切ったら赤
    color = state.canWrite ? "#FBBF24" : "var(--red)";
    cta = ' <span style="text-decoration:underline; white-space:nowrap;">' + i18n_t("app.misc.register_link_html") + '</span>';
    title = i18n_t("app.label.registration_required_click");
  } else if (!state.canWrite) {
    color = "var(--red)";
    cta = ' <span style="text-decoration:underline; white-space:nowrap;">' + i18n_t("app.misc.pay_link_html") + '</span>';
    // ja は「¥{limit}」表記、他言語は USD 換算の通貨込み文字列を渡す
    const limitStr = (i18n_getLang() === "ja")
      ? limitJpy.toLocaleString()
      : `$${(limitJpy / JPY_PER_USD).toFixed(2)}`;
    title = i18n_t("app.label.usage_limit_reached_click_to_pay", { limit: limitStr });
  } else if (owedJpy >= limitJpy * 0.6) {
    color = "#FBBF24";
    cta = ' <span style="text-decoration:underline; white-space:nowrap;">' + i18n_t("app.misc.pay_link_html") + '</span>';
  }

  // 利用額を「整数部を主に、小数部を従に」visual hierarchy で表示 (旧残高表示と同 pattern)
  const lang = i18n_getLang();
  let usageLabel;
  if (lang === "ja") {
    const formatted = owedJpy.toLocaleString("ja-JP", {
      minimumFractionDigits: 2,
      maximumFractionDigits: 2,
    });
    const [intPart, decPart] = formatted.split(".");
    usageLabel = `<span style="white-space:nowrap;">¥${intPart}<span style="font-size:0.7em; opacity:0.65; vertical-align:baseline;">.${decPart}</span></span>`;
  } else {
    const formatted = owedUsd.toLocaleString("en-US", {
      minimumFractionDigits: 4,
      maximumFractionDigits: 4,
    });
    const [intPart, decPart] = formatted.split(".");
    usageLabel = `<span style="white-space:nowrap;">$${intPart}<span style="font-size:0.7em; opacity:0.65; vertical-align:baseline;">.${decPart}</span></span>`;
  }
  const usagePrefix = isTrialDisplay
    ? `<span style="font-size:12px; opacity:0.8; margin-right:3px; white-space:nowrap;">${i18n_t("app.label.trial_usage_prefix")}</span>`
    : (isCorpDisplay
        ? `<span style="font-size:12px; opacity:0.8; margin-right:3px; white-space:nowrap;">${i18n_t("app.label.corp_usage_prefix")}</span>`
        : `<span style="font-size:12px; opacity:0.8; margin-right:3px; white-space:nowrap;">${i18n_t("app.label.usage_prefix")}</span>`);
  if (isCorpDisplay) {
    // tooltip で「支払いは超過分のみ」と現在の超過額を明示 (ja=¥ / 他=USD の整形済み文字列を渡す)
    const isJaHdr = (i18n_getLang() === "ja");
    const includedJpy = state.corpIncludedJpy ?? 1000;
    const payableUsd = (state.owedUsdMicro || 0) / 1_000_000;
    title = i18n_t("app.label.corp_usage_title", {
      included: isJaHdr ? `¥${includedJpy.toLocaleString()}` : `$${(includedJpy / JPY_RATE_HDR).toFixed(2)}`,
      payable: isJaHdr ? `¥${Math.round(payableUsd * JPY_RATE_HDR).toLocaleString()}` : `$${payableUsd.toFixed(2)}`,
    });
  }
  const perWriteCost = perWriteCostDisplay();
  const subLabel = perWriteCost
    ? `<span class="usage-sub" style="font-size:13px; opacity:0.85; margin-left:4px; white-space:nowrap;">(${perWriteCost})</span>`
    : "";
  return `<button type="button" data-action="open-purchase-modal" title="${title}" style="background:transparent; border:none; padding:2px 6px; cursor:pointer; color:${color}; text-decoration:none; font-weight:600; font-size:14px; display:inline-flex; flex-wrap:wrap; align-items:center; justify-content:flex-start; text-align:left; column-gap:4px; row-gap:2px; max-width:100%;">
            <span class="usage-l1" style="display:inline-flex; align-items:center; gap:4px; white-space:nowrap;"><span aria-hidden="true">💳</span>${usagePrefix}</span><span class="usage-l2" style="display:inline-flex; align-items:center; column-gap:4px; row-gap:2px;"><span style="white-space:nowrap;">${usageLabel}${subLabel}</span>${cta}</span>
          </button>`;
}

/**
 * Phase 7.0w-AN.3: format the per-write cost in user's display currency,
 * 整数部と小数部の visual hierarchy 付き (残高表示と統一)。
 *
 * lang === "ja"      → ¥X.XX/回   (固定 2 桁、整数 thousand separator)
 * その他の language  → $X.XXXX/write (固定 4 桁、整数 thousand separator)
 *
 * 小数部は font-size 0.7em + opacity 0.65 で控えめに表示 (HTML 返り値)。
 * Stripe checkout は getStripeCurrency() で ja=jpy / 他=usd を選択するので、
 * 表示通貨と決済通貨が常に一致する。
 *
 * Returns an HTML string like "¥1<small>.85</small>/回" / "$0<small>.0130</small>/write"
 * or null if unknown.
 */
// 2026-10-27: 円表示の換算レートは請求と同じもの (サーバが返す jpyPerUsd、既定 154) を使う。
//   以前は「1 回の目安」だけ 150 で換算しており、請求 (154) と食い違っていた。
function _jpyPerUsd() {
  return (typeof state.jpyPerUsd === "number" && state.jpyPerUsd > 0) ? state.jpyPerUsd : 154;
}

function perWriteCostDisplay() {
  // Phase 7.5ZN: header display は tier 1 baseline (= LP / pricing.html と同源)。
  // 直近 write が大きいファイルでも header の cost 感覚は base rate を保つ。
  // 実際の課金は tier ごとに変動するが、 disclaimer で説明済み。
  const usd = (typeof state.perWriteUsdBase === "number" && state.perWriteUsdBase > 0)
    ? state.perWriteUsdBase
    : state.perWriteUsd;
  if (typeof usd !== "number" || !(usd > 0)) return null;
  const lang = i18n_getLang();
  const unit = i18n_t("app.label.per_write_unit");

  let formatted;
  let prefix;
  if (lang === "ja") {
    const JPY_PER_USD = _jpyPerUsd();  // 2026-10-27: 請求と同じレート (旧: 表示専用の 150)
    const jpy = usd * JPY_PER_USD;
    formatted = jpy.toLocaleString("ja-JP", {
      minimumFractionDigits: 2,
      maximumFractionDigits: 2,
    });
    prefix = "¥";
  } else {
    formatted = usd.toLocaleString("en-US", {
      minimumFractionDigits: 4,
      maximumFractionDigits: 4,
    });
    prefix = "$";
  }
  const [intPart, decPart] = formatted.split(".");
  return `${prefix}${intPart}<span style="font-size:0.78em; opacity:0.7;">.${decPart}</span>${unit}`;
}


/**
 * Phase 5.3: vault のストレージ使用率を header に表示する pill。
 * 80% 超で黄色、95% 超で赤。クリックで簡易説明 alert。
 */
function renderStorageUsageHtml(vault) {
  if (!vault) return "";
  let bytes;
  try { bytes = new TextEncoder().encode(JSON.stringify(vault)).length; }
  catch { return ""; }
  // Phase 6.8.10: 表示は「実用上限 (cheapest tier) = 80 KiB」基準。
  //   < 80 KiB  → tier 1 (cheapest)。% は 80 KiB に対する割合
  //   80-160 KiB → tier 2 (~2x コスト)。% > 100 になるが visually +X% で示す
  //   160-230 KiB → tier 3 (~3x コスト)
  //   > 230 KiB → save block (server reject)
  const softBytes = VAULT_BUCKET_SOFT_BYTES;        // 80 KiB
  const tier2Bytes = VAULT_BUCKET_TIER2_BYTES;      // 160 KiB
  const blockBytes = VAULT_SIZE_BLOCK_BYTES;        // 230 KiB hard cap

  const pctSoft = Math.round((bytes / softBytes) * 100);
  let color = "var(--muted, #94a3b8)";
  let tierLabel = "";
  if (bytes >= blockBytes) {
    color = "var(--red, #ef4444)";
    tierLabel = " 🚫";
  } else if (bytes >= tier2Bytes) {
    color = "var(--red, #ef4444)";
    tierLabel = " ⚠ Tier 3";
  } else if (bytes >= softBytes) {
    color = "#F97316";  // orange-500
    tierLabel = " ⚠ Tier 2";
  } else if (pctSoft >= 75) {
    color = "#FBBF24";  // amber-400
  }
  const kb = (bytes / 1024).toFixed(0);
  const softKb = (softBytes / 1024).toFixed(0);
  const blockKb = (blockBytes / 1024).toFixed(0);
  // 表示する % は「cheapest tier 80 KiB に対する割合」。100 を超えると
  // 次 tier に入っている合図 (色 + tierLabel)。
  const displayPct = Math.min(999, pctSoft);
  const alertMsg = i18n_t("app.alert.drive_size_full", { kb, blockKb, pct: displayPct });
  const titleText = i18n_t("app.label.drive_size_kb_short", { kb, blockKb: softKb });
  const escapedAlert = alertMsg.replace(/&/g, "&amp;").replace(/"/g, "&quot;");
  return `<button type="button" data-action="show-alert" data-alert-msg="${escapedAlert}" title="${titleText}" style="background:transparent; border:none; padding:2px 6px; cursor:pointer; color:${color}; font-weight:500; font-size:13px;">
            📦 ${displayPct}%${tierLabel}
          </button>`;
}

// Last known Arweave status per txid → displayed in header.
const txStatusCache = new Map();

// Phase 5.3-O: tx 状態の単調 (monotonic) 化。
// gateway の間欠 404 / 502 で bundling → not_found 等の i18n_t("app.tx.regression") が起きないよう、
// 「より強い状態を一度観測したら降格させない」ロジック。Arweave は永続なので
// 一度配信されたデータは消えない (false negative はネット側の問題)。
const _STATE_RANK = {
  error: 0,
  not_found: 1,
  bundling: 2,
  pending: 2,
  delivered: 3,  // 旧値、互換のため残す
  confirmed: 4,
};

/**
 * 旧 cache と新観測を比較し、降格になる更新は無視 (= 旧を維持)。
 * 同じ rank の場合は新を採用 (例: bundling → bundling、属性が更新されることがある)。
 * @returns {object} 採用された status (cache に書く前の最終決定)
 */
function _setStatusMonotonic(txid, next) {
  if (!next || typeof next !== "object" || !next.state) {
    // 不正な値は無視 (旧を維持)
    return txStatusCache.get(txid);
  }
  const prev = txStatusCache.get(txid);
  const nextRank = _STATE_RANK[next.state] ?? 0;
  const prevRank = prev?.state ? (_STATE_RANK[prev.state] ?? 0) : -1;
  if (nextRank < prevRank) {
    // 降格: 旧を維持。詳細属性 (latestPoll 等) だけは merge してもよい
    return prev;
  }
  // Phase 7.0e refine v8: cache 更新を records list の該当 badge にも broadcast。
  // 詳細 modal の polling や header polling で status が変わった瞬間、records 一覧の
  // 同 txid の badge も即時更新される (古い「受領未配信」が残らないように)。
  const stateChanged = !prev || prev.state !== next.state;
  txStatusCache.set(txid, next);
  if (stateChanged && typeof updateRecordTxBadges === "function") {
    // microtask で 1 回呼び出し (連続呼出時の DOM thrash 防止)
    queueMicrotask(() => updateRecordTxBadges());
  }
  return next;
}
let txPollTimer = null;

function renderTxStatusHtml(txid) {
  // v5: 暗号化済み blob を Arweave にそのまま渡しているため、生 URL を
  // クリックすると正体不明のバイナリが download されてしまう。これを避けるため、
  // バッジ自体は <button> にして、クリックすると tx 詳細モーダルを開く。
  // モーダル内で技術詳細・ViewBlock リンク等を disclaimer 付きで提供する。
  const short = txid.slice(0, 8) + "…";
  const status = txStatusCache.get(txid);
  let badge, badgeColor = "var(--accent)";
  if (!status) {
    badge = i18n_t("app.tx_detail.state_confirming");
  } else if (status.state === "bundling") {
    badge = i18n_t("app.tx.badge_bundling");
  } else if (status.state === "pending") {
    badge = i18n_t("app.tx.badge_propagating_short");
  } else if (status.state === "confirmed") {
    badge = i18n_t("app.tx.badge_confirmed");
  } else if (status.state === "not_found") {
    // Phase 5.3-X: 「Turbo 受領未配信」= Turbo は受領済み (失われない) だが
    // bundle 未割当で gateway 配信前 (他端末から読めない)。状態を正確に表現。
    badge = i18n_t("app.tx.badge_received");
    badgeColor = "var(--accent)";
  } else if (status.state === "rate_limited") {
    badge = i18n_t("app.tx.badge_paused");
    badgeColor = "var(--muted)";
  } else if (status.state === "error") {
    badge = i18n_t("app.tx.badge_check_failed");
    badgeColor = "var(--muted)";
  } else {
    badge = i18n_t("app.tx.badge_view_details");
    badgeColor = "var(--muted)";
  }
  // Phase 6.7-5: inline onclick は CSP で blocked。data-action で event delegation。
  // 元コードは title=i18n_t(...) と書かれていたが文字列になっていなかったので併せて修正。
  const titleText = i18n_t("app.tx.click_for_details");
  return `
    <button type="button" data-action="open-tx-detail" data-txid="${txid}" title="${titleText}" style="background:transparent; border:1px solid var(--line); border-radius:6px; padding:2px 8px; cursor:pointer; color:${badgeColor}; font-size:13px; display:inline-flex; align-items:center; gap:4px; word-break:keep-all;">
      ${badge} <code style="color:inherit; font-size:12px;">${short}</code>
    </button>
  `;
}

async function pollTxStatusOnce(txid) {
  const observed = await getTxStatus(txid);
  // Phase 5.3-O: 降格を防ぐ単調更新
  const status = _setStatusMonotonic(txid, observed) ?? observed;
  // Phase 7.0p hotfix (429): refreshHeader → fetchVaultStatus → /api/balance は
  // **vault** の tx 状態を表示するためのもの。record file txid の poll では呼ばない
  // (records が N 件あると 1 renderRecordsList で N 回 /api/balance に発火し 429)。
  if (txid && txid === state.latestTxId) {
    const identity = readClientIdentity();
    const el = document.getElementById("header-account");
    if (identity && el) {
      await refreshHeader();
    }
  }
  return status;
}


// Phase 5.3-P: タブにフォーカス復帰時、cache 内の current latest tx を強制再 poll。
// long backoff 中でも即時更新される (= ユーザーが「待ってる間に確認してくれた」UX)
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState !== "visible") return;
  // Phase 7.5c: Stripe 購入完了でタブ復帰したケースを取りこぼさないため、
  //   Add Entry modal が開いていれば必ず credit を refetch する。 polling が
  //   timeout 済 / 動いてない場合の救済。
  try {
    const modalBg = document.getElementById("modal-bg");
    if (modalBg && !modalBg.classList.contains("hidden")) {
      refreshHeader().catch(() => {});
    }
  } catch {}
  for (const txid of txStatusCache.keys()) {
    const cached = txStatusCache.get(txid);
    if (cached?.state === "confirmed" && (cached.confirmations ?? 0) >= 2) continue;
    if (typeof txPollTimer !== "undefined" && txPollTimer) {
      clearTimeout(txPollTimer);
      txPollTimer = null;
    }
    pollTxStatusOnce(txid).then(() => {
      txPollErrorStreak = 0;
      scheduleTxStatusPoll(txid);
    }).catch(() => {});
    break;  // 1 件だけで十分 (latest が最も気になる)
  }
  // Stripe 購入直後の残高 polling 中なら、 タブ復帰時に即 1 回 poll して反映を待たせない
  if (_balancePollTimer && typeof _balancePollTick === "function") {
    _balancePollTick();
  }
});

// Consecutive-error / rate-limit backoff. Resets to 0 on any non-error response.
let txPollErrorStreak = 0;
const MAX_TX_POLL_ERRORS = 30;  // Phase 5.3-P: not_found backoff (max 5min) で 30 回 = ~2 時間継続

function scheduleTxStatusPoll(txid) {
  if (txPollTimer) clearTimeout(txPollTimer);
  const status = txStatusCache.get(txid);
  // Stop polling once we have ≥2 confirmations — the tx is safely permanent.
  if (status?.state === "confirmed" && (status.confirmations ?? 0) >= 2) {
    txPollErrorStreak = 0;
    return;
  }
  // Give up for the session if the gateway has been unreachable repeatedly.
  if (txPollErrorStreak >= MAX_TX_POLL_ERRORS) {
    return;
  }

  let delay;
  if (status?.state === "rate_limited") {
    // Respect Retry-After, but never poll more frequently than once a minute.
    delay = Math.max(60_000, (status.retryAfterSeconds ?? 60) * 1000);
  } else if (status?.state === "error") {
    // Exponential backoff: 30s, 60s, 120s, 240s, 480s
    delay = Math.min(480_000, 30_000 * Math.pow(2, txPollErrorStreak));
  } else if (status?.state === "confirmed") {
    delay = 120_000; // 2 min between "any confirmation" and "deeply confirmed"
  } else if (status?.state === "not_found") {
    // Phase 5.3-P: 5s → 10s → 20s → 60s → 120s → 300s (Phase 7.5e で前半短縮)
    const backoff = [5, 10, 20, 60, 120, 300];
    delay = (backoff[Math.min(txPollErrorStreak, backoff.length - 1)]) * 1000;
  } else if (status?.state === "bundling") {
    // Phase 7.5e: bundling 状態 = Turbo CDN で取れる状態。 user が画面を
    // 見ている時に「Turbo配信中」のまま 60s 待たされるのは UX 悪い。 15s に
    // 短縮 (= Arweave block 昇格は通常 30-60s で起きるので 1-2 周期で確認可能)。
    delay = 15_000;
  } else if (!status) {
    // Phase 5.3-Q: 初回 poll を 8s → 2s に短縮。「⏳ 確認中」表示時間を最小化。
    delay = 2_000;
  } else {
    // pending — Phase 7.5e: 30s → 10s (= 確認反映を高速化、 各 user 個別 polling
    // で gateway 負荷も限定的)。
    delay = 10_000;
  }

  txPollTimer = setTimeout(async () => {
    const next = await pollTxStatusOnce(txid);
    if (next.state === "rate_limited" || next.state === "error" || next.state === "not_found") {
      txPollErrorStreak += 1;
    } else {
      txPollErrorStreak = 0;
    }
    if (next.state !== "confirmed" || (next.confirmations ?? 0) < 2) {
      scheduleTxStatusPoll(txid);
    }
  }, delay);
}

// =====================================================================
// Utility
// =====================================================================
function escape(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  })[c]);
}

// =====================================================================
// Init
// =====================================================================
// =====================================================================
// Phase 7.1-W: Profile picker — routing + handlers
// =====================================================================

async function _routeOnStartup({ forcePicker = false } = {}) {
  // Phase 7.1-AE.3 撤回 (2026-06-06): 起動時 auto-prune を削除。
  //   理由: prune が false positive で使える vault を消す事例が user 実機で発生した。
  //   代替: Phase 7.1-AD の picker 赤バッジ + 手動削除 UI で「使えない profile」 を
  //         user に判断させる方が安全。 _pruneEmptyProfiles() は手動呼出 用に
  //         関数定義のみ残す (= 必要なら debug console 等から呼べる)。
  const { listProfiles, getActiveProfileId, setActiveProfileId, dedupeProfiles, relabelAllAuto } = await import("/lib/profiles.js?v=3b8088da");
  // Phase 7.1-AE: 起動時に同一 drive の重複 profile を統合 (localStorage 整理のみ)。
  try { dedupeProfiles(); relabelAllAuto(); } catch (e) { console.warn("[startup] dedupe/relabel failed:", e?.message); }
  const profiles = listProfiles();

  // Detect invite URL — もし profile が既に 1+ ある状態で invite を踏んだなら
  // 「会社用 profile を新規作成しますか?」を picker 経由で誘導する。
  const hasInvite = !!_inviteCode;

  if (profiles.length === 0) {
    // 完全新規 user — 古い flow (= signup view) へ。
    // signup 完了時に createProfile + setActiveProfileId が呼ばれる。
    showView("create");
    return;
  }

  if (profiles.length === 1 && !hasInvite && !forcePicker) {
    // 1 profile only + 起動時 → 自動選択 → unlock
    setActiveProfileId(profiles[0].id);
    _showUnlockOrCreate();
    return;
  }

  // 2+ profiles / invite / 明示的切替要求 → picker
  _renderProfilePicker(profiles, hasInvite);
}

function _renderProfilePicker(profiles, hasInvite) {
  const list = document.getElementById("picker-list");
  if (!list) { showView("create"); return; }
  list.innerHTML = "";
  for (const p of profiles) {
    // Phase 7.1-AD: 空 meta (outerKey/vaultId 無し) の profile は赤枠で表示し、
    // クリック時は unlock view に行く代わりに「これは空です、削除しますか?」
    // を出す。誤った migration / 中断された signup の救済用 UI。
    const metaRaw = localStorage.getItem(`arpass_vault_meta_v5__${p.id}`);
    let isEmpty = false;
    try {
      const meta = JSON.parse(metaRaw || "null");
      isEmpty = !meta || (typeof meta === "object" && !meta.appNameTag && !meta.vaultId);
    } catch { isEmpty = true; }

    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn-outline";
    btn.style.cssText = "width:100%; padding:14px 16px; text-align:left; display:flex; align-items:center; justify-content:space-between; gap:12px;" +
      (isEmpty ? " border-color:#DC2626; background:#FEF2F2;" : "");
    const icon = p.kind === "admin" ? "🏢" : p.kind === "corp" ? "🏬" : "🏠";
    const emptyBadge = isEmpty
      ? ` <span style="background:#DC2626; color:#fff; padding:1px 6px; border-radius:3px; font-size:10px; margin-left:6px;">${i18n_t("app.picker.empty_profile_badge") || "空 (使用不可)"}</span>`
      : "";
    const labelHtml = `<span style="font-weight:600; font-size:14px;">${icon} ${escapeHtml(displayLabel(p))}${emptyBadge}</span>`;
    const subHtml = `<span style="font-size:11px; opacity:0.6;">${(p.lastUsedAt || "").slice(0, 10)}</span>`;
    btn.innerHTML = `<div>${labelHtml}<br><span style="font-size:11px; opacity:0.5;">${escapeHtml(p.kind)}${p.companyId ? " — " + escapeHtml(p.companyId.slice(0,8)) : ""}</span></div>${subHtml}`;
    btn.addEventListener("click", async () => {
      const { setActiveProfileId, deleteProfile } = await import("/lib/profiles.js?v=3b8088da");
      if (isEmpty) {
        const ok = confirm(
          (i18n_t("app.picker.empty_profile_delete_confirm") ||
           "この profile (\"{label}\") は vault データが空で使用できません。\n\n削除しますか?\n(削除しても Arweave 上のデータは影響されません)")
          .replace("{label}", displayLabel(p))
        );
        if (ok) {
          deleteProfile(p.id);
          _routeOnStartup();
        }
        return;
      }
      setActiveProfileId(p.id);
      _showUnlockOrCreate();
    });
    list.appendChild(btn);
  }
  showView("picker");

  // invite banner — まだ invite を消費していない場合のみ
  if (hasInvite) {
    const note = document.createElement("div");
    note.style.cssText = "background:#FEF3C7; border-left:3px solid #F59E0B; padding:10px 12px; border-radius:6px; margin-top:14px; font-size:13px; line-height:1.6;";
    note.innerHTML = (i18n_t("app.picker.invite_hint") ||
      "📨 会社からの招待 URL を検知しました。「+ 新しいドライブを追加」から会社用の別ドライブを作成してください (既存のドライブは影響を受けません)。");
    list.appendChild(note);
  }
}

function _showUnlockOrCreate() {
  if (!hasVaultIdentity()) {
    showView("create");
  } else if (readMeta()?.mode === "hwkey") {
    // envelope v7 増分2: YubiKey 専用 vault — パスワード欄を隠し YubiKey 解錠に。
    showView("unlock");
    _applyHwkeyUnlockView();
    refreshHeader().catch(() => {});
  } else {
    showView("unlock");
    _applyNormalUnlockView();   // hwkey 画面からの復帰時に DOM を必ず通常表示へ戻す
    if (!_unlockIsPersonalLayout() && (hasPasskey() || getVaultAlg() === "pbkdf2+prf-hkdf-aes256gcm")) {
      document.getElementById("unlock-passkey-hint").classList.remove("hidden");
      _setI18nText(document.getElementById("unlock-subtitle"), "app.unlock.subtitle_password_with_passkey");
    }
    _focusUnlockMaster();
    refreshHeader().catch(() => {});
  }
}

// envelope v7 増分2: view-unlock を hwkey (YubiKey 専用) 用に切り替える。
//   パスワード欄・パスキーヒントを隠し、subtitle / ボタンを YubiKey 用に。
function _applyHwkeyUnlockView() {
  document.getElementById("unlock-master-box")?.classList.add("hidden");
  _clearDiceMasterInput("unlock-pw");
  const pw = document.getElementById("unlock-pw");
  if (pw) {
    pw.classList.add("hidden");
    pw.value = "";
    const pwLabel = document.querySelector('label[for="unlock-pw"]');
    if (pwLabel) pwLabel.classList.add("hidden");
  }
  document.getElementById("unlock-passkey-hint")?.classList.add("hidden");
  _setI18nText(document.getElementById("unlock-subtitle"), "app.unlock.subtitle_hwkey");
  _setI18nText(document.getElementById("unlock-btn"), "app.unlock.btn_hwkey");
  _renderUnlockStep();   // 2026-11-22: YubiKey は今までどおりの画面 (legacy)
}

// hwkey 専用ビューからの復帰。 _applyHwkeyUnlockView() の変更 (pw 欄非表示・
// subtitle/ボタン文言の YubiKey 化) を確実に元へ戻す。 これが無いと、一度
// YubiKey ドライブを選ぶと normal ドライブを選び直しても画面が YubiKey の
// まま固定されてしまう (= 全部 YubiKey で開く バグ)。
function _applyNormalUnlockView() {
  document.getElementById("unlock-master-box")?.classList.remove("hidden");
  const pw = document.getElementById("unlock-pw");
  if (pw) {
    pw.classList.remove("hidden");
    const pwLabel = document.querySelector('label[for="unlock-pw"]');
    if (pwLabel) pwLabel.classList.remove("hidden");
  }
  _setI18nText(document.getElementById("unlock-subtitle"), "app.unlock.subtitle_password");
  _setI18nText(document.getElementById("unlock-btn"), "app.unlock.btn_short");
  _renderUnlockStep();   // 2026-11-22: 個人の通常モードは新しい画面、 ビジネス・管理者は今までどおり
}

// =====================================================================
// 2026-11-22 (八巻さん「作って」): 解錠の画面を「手元にあるものから選ぶ」形に。 個人の通常モードだけ。
//   ふだん (main): 「マスターなし」が使えれば「顔・指紋で開く」を大きく、 その下に「マスターで開く」と「開けないとき」。
//     使えなければマスターの欄と「開く」(AB) と「開けないとき」。
//   開けないとき (have): マスター / Recovery の紙 / この電話の顔・指紋 を選ぶ (押すたびに ON / OFF)。 選んだものから道を決める:
//     マスター＋顔・指紋 (3 つ全部も) → mp (AB、 鍵は全部の一覧から = forcePicker)、 マスター＋紙 → mr (AC)、
//     紙＋顔・指紋 → rp (BC)、 1 つだけ → one (案内)。 解錠の関数は今のまま (_runUnlockAC / _runUnlockBC / unlock-btn)。
//   ビジネス・管理者・YubiKey は今までどおりの画面 (data-layout="legacy": 🆘 の欄と「別の Passkey で開錠する」)。
// =====================================================================
var _unlS;   // var: 起動の途中 (この行より前) に解錠の画面を出しても使えるように、 中身は _unlState() で作る
function _unlState() { return (_unlS ||= { step: "main", have: { m: false, r: false, p: false }, masterShown: false }); }
function _unlockReset() {
  const u = _unlState();
  u.step = "main"; u.have = { m: false, r: false, p: false }; u.masterShown = false;
  const rs = document.getElementById("unlock-have-rs");
  if (rs) rs.value = "";
}
function _unlockIsPersonalLayout() {
  try {
    if (readMeta()?.mode === "hwkey") return false;
    const id = _getActiveProfileIdForDice();
    const p = id ? _listProfilesForUnlock().find((x) => x.id === id) : null;
    return !p || !p.kind || p.kind === "personal";
  } catch (_) { return true; }
}
function _unlockQuickKind() {
  try { return readMeta()?.mode === "hwkey" ? null : quickUnlockAvailableHere(); } catch (_) { return null; }
}
// 選んだものから道を決める ("none" | "one" | "mp" | "mr" | "rp")。 決まりは unlock-have.js
function _unlockHaveRoute(have = _unlState().have) { return haveRoute(have); }
function _unlockShow(id, on) { document.getElementById(id)?.classList.toggle("hidden", !on); }
// 2026-11-22 (八巻さん「その案で」): 電話は「この電話の顔・指紋」、 パソコン・タブレットは「この端末の指紋・顔・PIN」。
//   見分けは、 保管場所の表示に使っている registrationEnv (iPhone・Android = 電話)。 決まりは unlock-have.js
let _unlPhone = null;
function _unlockOnPhone() {
  if (_unlPhone === null) {
    try { _unlPhone = isPhoneEnv(registrationEnv()); } catch (_) { _unlPhone = true; }
  }
  return _unlPhone;
}
function _dk(key) { return deviceKey(key, _unlockOnPhone()); }
// HTML に書いた文 (data-i18n) のうち、 言い方が違うものを、 この端末の言い方のキーに付け替える (言語を変えても続く)
function _applyDeviceWording(root) {
  if (!root) return;
  for (const attr of ["data-i18n", "data-i18n-html"]) {
    root.querySelectorAll("[" + attr + "]").forEach((el) => {
      const cur = el.getAttribute(attr) || "";
      const base = cur.endsWith("_pc") ? cur.slice(0, -3) : cur;
      const want = _dk(base);
      if (want === cur) return;
      el.setAttribute(attr, want);
      const t = i18n_t(want);
      if (attr === "data-i18n") el.textContent = t; else el.innerHTML = t;
    });
  }
}

function _renderUnlockStep() {
  const card = document.getElementById("unlock-card");
  if (!card) return;
  _applyDeviceWording(card);
  // 上のドライブの名前 (押すとドライブの切り替え)
  try {
    const id = _getActiveProfileIdForDice();
    const p = id ? _listProfilesForUnlock().find((x) => x.id === id) : null;
    const nameEl = document.getElementById("unlock-drive-name");
    if (nameEl) nameEl.textContent = p ? displayLabel(p) : i18n_t("app.unlock2.drive_unknown");
  } catch (_) {}
  const personal = _unlockIsPersonalLayout();
  card.dataset.layout = personal ? "personal" : "legacy";
  const newOnly = ["unlock-back-btn", "unlock-master-toggle", "unlock-have-box", "unlock-one-box", "unlock-rs-box",
    "unlock-step-note", "unlock-have-mr-btn", "unlock-have-rp-btn", "unlock-cant-row"];
  if (!personal) {
    // 今までどおり: 新しい要素を隠し、 見出しと「または、下でマスター…」を戻す (欄・ボタン・副題は _apply*UnlockView が決める)
    for (const id of newOnly) _unlockShow(id, false);
    _setI18nText(document.getElementById("unlock-heading"), "app.unlock.heading");
    _unlockShow("unlock-quick-or", true);
    _unlockShow("unlock-btn", true);
    card.dataset.step = "main";
    _unlockKeepClear();
    return;
  }
  const u = _unlState();
  const md = unlockStepModel({ step: u.step, quick: !!_unlockQuickKind(), masterShown: u.masterShown, have: u.have, phone: _unlockOnPhone() });
  card.dataset.step = md.step;
  _setI18nText(document.getElementById("unlock-heading"), md.heading);
  _setI18nText(document.getElementById("unlock-subtitle"), md.subtitle);
  _unlockShow("unlock-back-btn", md.show.back);
  _unlockShow("unlock-quick-box", md.show.quick);
  _unlockShow("unlock-quick-or", false);
  if (md.show.quick) _setI18nText(document.getElementById("unlock-quick-btn"), md.quickKey);
  _unlockShow("unlock-master-toggle", md.show.masterToggle);
  _unlockShow("unlock-master-box", md.show.masterBox);
  _unlockShow("unlock-passkey-hint", false);
  _unlockShow("unlock-have-box", md.show.haveBox);
  _unlockShow("unlock-one-box", md.show.oneBox);
  _unlockShow("unlock-rs-box", md.show.rsBox);
  const note = document.getElementById("unlock-step-note");
  if (note) {
    if (md.note) _setI18nText(note, md.note);
    note.classList.toggle("hidden", !md.note);
  }
  _unlockShow("unlock-btn", md.show.unlockBtn);
  _setI18nText(document.getElementById("unlock-btn"), "app.unlock2.btn_open");
  _unlockShow("unlock-have-mr-btn", md.show.mrBtn);
  _unlockShow("unlock-have-rp-btn", md.show.rpBtn);
  _unlockShow("unlock-cant-row", md.show.cantRow);
  // 開けないとき: 選んだもの (aria-pressed) と、 下の一言・「次へ」
  for (const k of ["m", "r", "p"]) {
    const b = document.getElementById("unlock-have-" + k);
    if (b) b.setAttribute("aria-pressed", md.pressed[k] ? "true" : "false");
  }
  const hn = document.getElementById("unlock-have-note");
  if (hn) { _setI18nText(hn, md.haveNote); hn.dataset.kind = md.haveNoteWarn ? "warn" : ""; }
  const next = document.getElementById("unlock-have-next");
  if (next) {
    next.disabled = md.nextDisabled;
    _setI18nText(next, md.nextKey);
  }
  _unlockKeepClear();
}
// 新しい版のお知らせ (画面の下に固定) が、 この段階のボタンに重なっていたら、 その分だけ送る (pwa-install.js)
const _UNLOCK_CLEAR_IDS = ["unlock-quick-btn", "unlock-master-toggle", "unlock-btn", "unlock-have-next", "unlock-have-mr-btn",
  "unlock-have-rp-btn", "unlock-one-back", "unlock-cant-link", "unlock-pw-rs-btn", "unlock-pk-rs-btn"];
function _unlockKeepClear() {
  try { keepClearOfUpdateBanner(_UNLOCK_CLEAR_IDS.map((id) => document.getElementById(id))); } catch (_) {}
}
window.addEventListener("arpass:sw-banner", _unlockKeepClear);
// 2026-11-23: 言葉の辞書が届いたとき・言語を変えたときに、 解錠の画面を描き直す。 上のドライブの名前は displayLabel() を
//   textContent で入れる (data-i18n ではない) ので、 辞書が来る前に描くと「Personal(…)」のまま残っていた。
//   ほかの文は _setI18nText で data-i18n を付けているので applyTranslations が描き直すが、 段階ごとの文もここでそろえる
onLangChange(() => {
  try {
    if (views.unlock && !views.unlock.classList.contains("hidden")) _renderUnlockStep();
  } catch (e) { console.warn("[unlock] lang:", e?.message ?? e); }
});
function _unlockGo(step) {
  const u = _unlState();
  u.step = step;
  document.getElementById("unlock-error")?.classList.add("hidden");
  _renderUnlockStep();
  setTimeout(() => {
    try {
      if (step === "mp" || step === "mr" || (step === "main" && u.masterShown)) _focusUnlockMaster();
      else if (step === "rp") document.getElementById("unlock-have-rs")?.focus();
      else if (step === "have") document.getElementById("unlock-have-m")?.focus();
    } catch (_) {}
  }, 30);
}
document.getElementById("unlock-master-toggle")?.addEventListener("click", () => {
  _unlState().masterShown = true;
  _renderUnlockStep();
  _focusUnlockMaster();
});
document.getElementById("unlock-cant-link")?.addEventListener("click", (e) => {
  e.preventDefault();
  _unlState().have = { m: false, r: false, p: false };
  _unlockGo("have");
});
document.getElementById("unlock-back-btn")?.addEventListener("click", () => {
  _unlockGo(_unlState().step === "have" ? "main" : "have");
});
document.querySelectorAll(".unlock-have-opt").forEach((b) => b.addEventListener("click", () => {
  const k = b.dataset.have;
  const u = _unlState();
  if (k in u.have) u.have[k] = !u.have[k];
  _renderUnlockStep();
}));
document.getElementById("unlock-have-next")?.addEventListener("click", () => {
  const to = nextStepFor(_unlState().have);
  if (to) _unlockGo(to);
});
document.getElementById("unlock-one-back")?.addEventListener("click", () => _unlockGo("have"));
document.getElementById("unlock-have-mr-btn")?.addEventListener("click", () => _runUnlockAC(
  document.getElementById("unlock-pw").value,
  document.getElementById("unlock-have-rs").value.trim(),
  document.getElementById("unlock-have-mr-btn"),
));
document.getElementById("unlock-have-rp-btn")?.addEventListener("click", () => _runUnlockBC(
  document.getElementById("unlock-have-rs").value.trim(),
  document.getElementById("unlock-have-rp-btn"),
));

// envelope v7 増分2: YubiKey 専用モードの作成フロー
document.getElementById("goto-hwkey-create")?.addEventListener("click", (e) => {
  e.preventDefault();
  if (_isMacSafari()) {
    // Mac Safari は WebAuthn 仕様差で他ブラウザ/他端末と共有不可。
    //   ブロックはせず注意喚起のみ (作成は許可)。
    toast(i18n_t("app.hwkey.mac_safari_unsupported"), "warn", 14000);
  }
  showView("create-hwkey");
});
// envelope v7 増分2: 別の端末に YubiKey を持ってきたときの「この端末で開く」。
//   unlockWithHwkey は localStorage meta 不要 — YubiKey の userHandle が運ぶ
//   keyslot 所在タグから Arweave 上の keyslot blob と vault を辿り、解錠後に
//   meta をこの端末へ書き込むところまで自己完結する。
// envelope v7 増分2: 別端末で YubiKey からドライブを開く。
//   Safari は WebAuthn get() ごとに新しいユーザー操作を要求するため、
//   PRF が 1 回の get で取れない場合は「もう一度タップ」に分ける。
let _hwkeyUnlockBusy = false;

// envelope v7 増分2: Mac の Safari 判定。 Mac Safari は WebAuthn PRF が
//   他ブラウザと非互換で YubiKey モードが使えない (= keyslot 復号不可)。
//   iPad は UA が "Macintosh" になるため maxTouchPoints で実機 Mac と区別。
function _isMacSafari() {
  try {
    const ua = navigator.userAgent || "";
    const isApple = /Macintosh|Mac OS X/.test(ua);
    const isIOS = /iPhone|iPad|iPod/.test(ua);
    const isRealMac = isApple && !isIOS && (navigator.maxTouchPoints || 0) <= 1;
    const isSafari = /Safari\//.test(ua) &&
      !/(Chrome|Chromium|CriOS|Edg|EdgiOS|OPR|OPiOS|FxiOS|Firefox)/.test(ua);
    return isRealMac && isSafari;
  } catch { return false; }
}

// Phase 7.5S: Android Chrome の CredentialManager API は USB security key
//   経由の WebAuthn PRF 拡張をまだ完全サポートしていない (Chrome 132+ で
//   段階的対応)。 加えて PIN 設定済 YubiKey では UV モード差で PRF 値が
//   別物になるため、 iPhone で作った hwkey vault は Android Chrome で
//   開けない (現状の不可避制限)。
//   user に 「Mac/PC Chrome 推奨」 を事前案内するために検知 helper を用意。
function _isAndroid() {
  try {
    return /Android/i.test(navigator.userAgent || "");
  } catch { return false; }
}

async function _finishHwkeyUnlock(r) {
  state.vault = r.vault;
  state.latestTxId = r.latestTxId;
  await refreshHeader();
  renderList();
  showView("vault");
  initSaveFlow();
  toast(i18n_t("app.hwkey_unlock.done"), "ok");
}

// envelope v7 増分2: hwkey 解錠の共通フロー (discoverable 2 タップ)。
//   同一端末・新端末どちらも同じ。 picker get (allowCredentials 空) は
//   iPhone/Mac Safari でも素直に YubiKey に直行する。 一方 specific get
//   (meta.credentialId 名指し) は iPhone Safari で「資格情報が見つかりません」
//   を出すため使わない。
//   1 回目: YubiKey を特定。 2 回目: その鍵を名指しして PRF を取得 → 解錠。
//     (PRF は必ず specific get で取る。 picker get の PRF は keyslot と
//      一致しないことがある。)
//   btn: 文言切替の対象要素 / err: エラー表示要素 / idleLabel: 通常時の文言。
async function _hwkeyUnlockFlow(btn, err, idleLabel, opts = {}) {
  if (_hwkeyUnlockBusy) return;
  _hwkeyUnlockBusy = true;
  if (err) err.classList.add("hidden");
  if (btn) {
    btn.style.pointerEvents = "none";
    btn.style.opacity = "0.6";
    btn.textContent = i18n_t("app.hwkey_unlock.checking");
  }
  // Phase 7.5P: 段階別 progress + console.time で「どこが遅いか」を可視化
  const _t0 = performance.now();
  const _phase = (key) => {
    const dt = Math.round(performance.now() - _t0);
    // Phase 7.5P: vault-client.js から phase キーが渡ってくる場合は i18n_t で解決
    const label = (typeof key === "string" && /^phase_/.test(key))
      ? (i18n_t("app.hwkey_unlock." + key) || key)
      : key;
    console.log("[hwkey-unlock] +" + dt + "ms — " + label);
    if (btn) btn.textContent = label;
  };
  try {
    _phase("phase_passkey");
    const a = await hwkeyAuthenticateForUnlock(opts);
    _phase("phase_lookup");
    const { createProfile, setActiveProfileId, getActiveProfileId } = await import("/lib/profiles.js?v=3b8088da");
    if (!getActiveProfileId()) {
      setActiveProfileId(createProfile({ kind: "personal" }).id);
    }
    // unlockWithHwkeyAuthed が内部で更に細かい段階を出すように設定
    a.__onPhase = _phase;
    let r;
    try {
      r = await unlockWithHwkeyAuthed(a);
    } catch (e1) {
      // 一覧で選んだ鍵が YubiKey 内の最新でないと、 Android は PRF を渡さないか別の鍵の
      //   PRF を渡す (= 同じ YubiKey の古いドライブが開けない)。 名指しで取り直して 1 回だけ再試行。
      const prfMismatch = e1?.code === "prf_unsupported" || e1?.code === "hwkey_keyslot_decrypt_failed";
      if (!a.viaPicker || !prfMismatch || !a.credentialId?.length) throw e1;
      console.warn("[hwkey-unlock] 一覧で選んだ鍵の PRF が合わない — 名指しで再試行:", e1.code);
      _phase(i18n_t("app.hwkey_unlock.tap_again"));
      const b = await hwkeyReauthNamed(a);
      b.__onPhase = _phase;
      r = await unlockWithHwkeyAuthed(b);
    }
    await _finishHwkeyUnlock(r);
    // Android TWA autofill の provision は vault-client.unlockWithHwkeyAuthed 内で
    //   provisionAndroidAutofill により credId+userHandle を直行キャッシュに上書きするため、
    //   ここでの個別 provision は不要(統一: 最後に解錠した Vault を hwkey/AB 問わず追従)。
    console.log("[hwkey-unlock] DONE total=" + Math.round(performance.now() - _t0) + "ms");
  } catch (e2) {
    console.warn("[hwkey-unlock] failed:", e2?.name, e2?.code, e2?.message);
    if (err) {
      if (e2?.code === "passkey_no_response") {
        _showPasskeyNoResponse(err);
      } else if (e2?.name === "NotAllowedError") {
        err.textContent = i18n_t("app.error.passkey_cancelled");
      } else if (e2?.code === "hwkey_wrong_passkey_type") {
        err.textContent = i18n_t("app.hwkey_unlock.wrong_key");
      } else if (e2?.code === "hwkey_not_propagated") {
        err.textContent = i18n_t("app.hwkey_unlock.not_propagated");
      } else if (e2?.code === "hwkey_keyslot_decrypt_failed" && _isMacSafari()) {
        // Mac Safari は WebAuthn 仕様差で他ブラウザ作成の vault を開けない。
        //   「共有不可」の注意文言で理由を説明する。
        err.textContent = i18n_t("app.hwkey.mac_safari_unsupported");
      } else {
        err.textContent = `${i18n_t("app.hwkey_unlock.err")} (${e2?.code || e2?.message || String(e2)})`;
      }
      err.classList.remove("hidden");
    }
  } finally {
    _hwkeyUnlockBusy = false;
    if (btn) {
      btn.style.pointerEvents = "";
      btn.style.opacity = "";
      btn.textContent = idleLabel;
    }
  }
}

document.getElementById("goto-hwkey-unlock")?.addEventListener("click", (e) => {
  e.preventDefault();
  if (_isMacSafari()) {
    // Mac Safari は共有不可。 ブロックはせず注意喚起のみ (解錠は続行)。
    toast(i18n_t("app.hwkey.mac_safari_unsupported"), "warn", 14000);
  }
  // Phase 7.5T: Android Chrome 検知は残すが、 過剰警告は外す。
  //   user 報告で 「以前は Android 動いていた」 とのこと → 軽率な「未対応」 表示は
  //   逆効果。 unlock を素直に試行し、 失敗時のエラーから原因を切り分ける。
  // YubiKey に複数ドライブの鍵があると、 タッチ後に鍵の一覧が出る。 その選び方を先に出しておく。
  document.getElementById("hwkey-unlock-list-hint")?.classList.remove("hidden");
  _hwkeyUnlockFlow(
    document.getElementById("goto-hwkey-unlock"),
    document.getElementById("create-error"),
    i18n_t("app.create.goto_hwkey_unlock"),
    { forcePicker: true },   // 別端末導線は iOS/PC で一覧表示。Android は内部で specific 維持。
  );
});
document.getElementById("hwkey-create-back")?.addEventListener("click", () => {
  showView("create");
});
document.getElementById("hwkey-create-btn")?.addEventListener("click", async () => {
  const err  = document.getElementById("hwkey-create-error");
  const prog = document.getElementById("hwkey-create-progress");
  err.classList.add("hidden");
  if (!document.getElementById("hwkey-ack")?.checked) {
    err.textContent = i18n_t("app.hwkey_create.err_ack");
    err.classList.remove("hidden");
    return;
  }
  const keyCount = parseInt(document.getElementById("hwkey-count")?.value, 10) || 2;
  const btn = document.getElementById("hwkey-create-btn");
  btn.disabled = true;
  btn.innerHTML = `<span class="spin"></span> ${i18n_t("app.hwkey_create.creating")}`;
  try {
    const { createProfile, setActiveProfileId, getActiveProfileId } = await import("/lib/profiles.js?v=3b8088da");
    if (!getActiveProfileId()) {
      const p = createProfile({ kind: "personal" });
      setActiveProfileId(p.id);
    }
    const r = await createHwkeyVault(keyCount, _defaultPasskeyDisplayName(), _turnstileToken, {
      onBeforeKey: (i, total) => {
        prog.classList.remove("hidden");
        // 2 本目以降は、同じ鍵を二重登録しないよう差し替えを待つ。
        if (i > 0) {
          const ok = confirm(i18n_t("app.hwkey_create.swap_prompt", { n: i + 1, total }));
          if (!ok) throw new Error("cancelled");
        }
        prog.textContent = i18n_t("app.hwkey_create.progress", { n: i + 1, total });
      },
      onTouchAgain: () => {
        prog.textContent = i18n_t("app.hwkey_devices.touch_again");
      },
    });
    prog.classList.add("hidden");
    state.vault = r.vault;
    state.latestTxId = r.latestTxId;
    // 2026-07-12: refreshHeader (= /api/balance) を await しない。遅い回線では
    //   数十秒かかり、解錠済みなのに vault 画面が出ないのはこれが原因だった。
    //   失敗時は retry (利用額行が空のままにならないように)。
    refreshHeaderWithRetry();
    renderList();
    showView("vault");
    initSaveFlow();
    toast(i18n_t("app.hwkey_create.done"), "ok");
  } catch (e) {
    prog.classList.add("hidden");
    console.warn("[hwkey-create] failed:", e?.name, e?.message);
    showSaveError(err, e, i18n_t("app.error.failed"));
  } finally {
    btn.disabled = false;
    btn.textContent = i18n_t("app.hwkey_create.button");
  }
});

// ロック画面 → picker に戻る (= プロファイル切替)
document.getElementById("unlock-switch-profile-link")?.addEventListener("click", async (e) => {
  e.preventDefault();
  const { clearActiveProfile } = await import("/lib/profiles.js?v=3b8088da");
  clearActiveProfile();
  _routeOnStartup({ forcePicker: true });
});

// 「+ 新しいドライブを追加」 — picker 内で発火
document.getElementById("picker-new-btn")?.addEventListener("click", async () => {
  // Phase 7.1-W hotfix (2026-06-06): ここで createProfile しない。
  //   理由: user が create view でリロード / 戻る すると 「空 profile」 が picker に残り、
  //   繰り返すと husk が増える regression があった。
  //   createProfile は create-btn click 時 (= line ~1177 のフォールバック) で行う。
  const { clearActiveProfile } = await import("/lib/profiles.js?v=3b8088da");
  clearActiveProfile();
  _renderCreateBackToPicker();
  showView("create");
});

// Phase 7.1-W hotfix (2026-06-06): create view 上の 「← ドライブ一覧に戻る」 link
async function _renderCreateBackToPicker() {
  const { listProfiles } = await import("/lib/profiles.js?v=3b8088da");
  const profiles = listProfiles();
  const el = document.getElementById("create-back-to-picker");
  if (!el) return;
  // profile が 1 つ以上ある場合のみ link を表示 (= 0 個なら戻る先がない)
  if (profiles.length >= 1) el.classList.remove("hidden");
  else el.classList.add("hidden");
}

document.getElementById("create-back-to-picker-link")?.addEventListener("click", (e) => {
  e.preventDefault();
  _routeOnStartup({ forcePicker: true });
});

// Phase 7.1-AC: 「📲 機種追加コードで復旧」 picker 内で発火
// Phase 7.1-AE: 統一入口 _startBusinessJoinFlow に差し替え (招待 / 機種追加 共通)
document.getElementById("picker-device-add-btn")?.addEventListener("click", async () => {
  await _startBusinessJoinFlow();
});

// Phase 7.1-AD: create view (= 0 profile 状態) からも入れる
document.getElementById("create-device-add-btn")?.addEventListener("click", async () => {
  await _startBusinessJoinFlow();
});
// Phase 7.1-AG: device-add redeem view ボタン handler
document.getElementById("dar-submit")?.addEventListener("click", async () => {
  const codeEl = document.getElementById("dar-code");
  const nameEl = document.getElementById("dar-devicename");
  const pwEl = document.getElementById("dar-master");
  const submitBtn = document.getElementById("dar-submit");
  const errEl = document.getElementById("dar-error");
  errEl?.classList.add("hidden");

  const code = (codeEl?.value || "").trim();
  const displayName = ((nameEl?.value || "").trim() || "新端末").slice(0, 100);
  const masterPw = pwEl?.value || "";

  if (code.length < 6 || code.length > 16) {
    _dar_showError(i18n_t("app.device_add.code_format_error") || "コード形式が不正です (6-16 文字)");
    codeEl?.focus();
    return;
  }
  if (!masterPw) {
    _dar_showError(i18n_t("app.device_add.master_required") || "マスターパスワードを入力してください");
    pwEl?.focus();
    return;
  }
  if (submitBtn) { submitBtn.disabled = true; submitBtn.textContent = i18n_t("app.device_add.submitting") || "コード送信中…"; }
  try {
    await _dar_runRedeem({ code, displayName, masterPw });
  } finally {
    if (submitBtn) { submitBtn.disabled = false; submitBtn.textContent = i18n_t("app.device_add.submit_btn") || "✅ コードで取得"; }
  }
});

document.getElementById("dar-cancel-form")?.addEventListener("click", () => {
  _routeOnStartup({ forcePicker: true });
});


// Phase 7.1-AE.3: 空 (vault_meta が outerKey/vaultId を持たない) profile を一括削除。
// signup 中断、createVault 失敗等で残った husk を放置せず prune する。返り値は削除件数。
async function _pruneEmptyProfiles() {
  const { listProfiles, deleteProfile } = await import("/lib/profiles.js?v=3b8088da");
  const profiles = listProfiles();
  let pruned = 0;
  for (const p of profiles) {
    const metaRaw = localStorage.getItem(`arpass_vault_meta_v5__${p.id}`);
    let isEmpty = false;
    try {
      const meta = JSON.parse(metaRaw || "null");
      isEmpty = !meta || (typeof meta === "object" && !meta.appNameTag && !meta.vaultId);
    } catch { isEmpty = true; }
    if (isEmpty) {
      try { deleteProfile(p.id); pruned++; } catch (e) { console.warn("[prune] delete failed:", p.id, e?.message); }
    }
  }
  if (pruned > 0) console.log(`[prune] removed ${pruned} empty profile(s)`);
  return pruned;
}

// Phase 7.1-AE: 統一入口 — 招待コード (新規) と機種追加コード (2台目以降) を
// 同じプロンプトで受け、フォーマットで自動分岐する。
//   - ARPASS-XXXX-XXXX (BASE32, ハイフン区切り) → 新規 signup (URL ?invite=... と同等の flow)
//   - 8 文字 b64u-safe        → 機種追加 (= device-add redeem)
async function _startBusinessJoinFlow() {
  try {
    // Phase 7.1-AE.3 撤回 (2026-06-06): auto-prune 削除。 上 _routeOnStartup の注釈参照。
    const code = window.prompt(
      i18n_t("app.business_join.prompt_code"),
      ""
    );
    if (!code) return;
    const c = code.trim();

    // Format 判別
    const isInviteFormat = /^ARPASS-[A-Z0-9]+-[A-Z0-9]+$/i.test(c);
    const isDeviceAddFormat = /^[A-Za-z0-9_-]{6,16}$/.test(c) && !isInviteFormat;

    if (isInviteFormat) {
      // 新規社員 signup フロー: _inviteCode を set して create view に行く
      _inviteCode = c.toUpperCase();
      const { createProfile, setActiveProfileId } = await import("/lib/profiles.js?v=3b8088da");
      const profile = createProfile({ kind: "corp" });
      setActiveProfileId(profile.id);
      // create view に行くと createVault({mode:'business'}) が動く (_inviteCode の存在で分岐)
      _renderInviteBanner();
      showView("create");
      toast(i18n_t("app.business_join.toast_invite_detected"), "info", 6000);
    } else if (isDeviceAddFormat) {
      // 機種追加 (= 2 台目以降): 既存 device-add redeem flow に pre-fill で投入
      await _startDeviceAddRedeemFlow(c);
    } else {
      alert(i18n_t("app.business_join.code_format_error"));
    }
  } catch (e) {
    // Phase 7.1-AE.2: silent failure を防ぐため try/catch でエラー可視化
    console.error("[business-join] flow failed:", e);
    alert((i18n_t("app.business_join.flow_error_prefix") || "エラー: ") + (e?.message || String(e)));
  }
}

async function _startDeviceAddRedeemFlow(preFilledCode = null) {
  // Phase 7.1-AG: prompt() 連発を廃止し、view-device-add-redeem の form/progress UI を使う。
  const formWrap = document.getElementById("dar-form-wrap");
  const progressWrap = document.getElementById("dar-progress-wrap");
  const codeEl = document.getElementById("dar-code");
  const nameEl = document.getElementById("dar-devicename");
  const pwEl = document.getElementById("dar-master");
  const errEl = document.getElementById("dar-error");
  const submitBtn = document.getElementById("dar-submit");

  // 初期化: form 表示、入力欄リセット
  errEl?.classList.add("hidden");
  if (formWrap) formWrap.classList.remove("hidden");
  if (progressWrap) progressWrap.classList.add("hidden");
  if (codeEl) codeEl.value = preFilledCode || "";
  if (nameEl) nameEl.value = _defaultPasskeyDisplayName() || "新端末";
  if (pwEl) pwEl.value = "";
  _clearDiceMasterInput("dar-master");
  if (submitBtn) { submitBtn.disabled = false; submitBtn.textContent = i18n_t("app.device_add.submit_btn") || "✅ コードで取得"; }

  showView("deviceAddRedeem");
  // 最初に focus すべき欄
  if (preFilledCode) {
    (pwEl || nameEl || codeEl)?.focus();
  } else {
    codeEl?.focus();
  }
}

// Phase 7.1-AG: 送信処理は submit button 経由 (= 既存 prompt() 連発を分離)
async function _dar_runRedeem({ code, displayName, masterPw }) {
  const errEl = document.getElementById("dar-error");
  const formWrap = document.getElementById("dar-form-wrap");
  const progressWrap = document.getElementById("dar-progress-wrap");
  const progressMsg = document.getElementById("dar-progress-msg");
  const pollStatus = document.getElementById("dar-poll-status");
  const countdownEl = document.getElementById("dar-countdown");

  // 1. ephemeral key
  let ephemeral;
  try {
    ephemeral = await generateEphemeralSigningState();
  } catch (e) {
    _dar_showError((i18n_t("app.device_add.ephemeral_failed") || "鍵生成失敗: ") + (e?.message || e));
    return;
  }
  const newDevicePubKeyB64 = b64uEncode(ephemeral.publicKeyRaw);

  // 2. redeem
  let redeemRes;
  try {
    redeemRes = await corpDeviceAddRedeemUI({ code, newDevicePubKey: newDevicePubKeyB64, displayName });
  } catch (e) {
    _dar_showError((i18n_t("app.device_add.redeem_failed") || "コード引き換え失敗: ") + (e?.message || e));
    return;
  }

  // 3. form → progress mode へ
  if (formWrap) formWrap.classList.add("hidden");
  if (progressWrap) progressWrap.classList.remove("hidden");
  if (progressMsg) {
    progressMsg.textContent = redeemRes.autoApprove
      ? (i18n_t("app.device_add.progress_msg_auto") || "コード受領。admin の自動承認を待っています…")
      : (i18n_t("app.device_add.progress_msg_manual") || "コード受領。admin の手動承認をお待ちください。 admin のアプリが起動中だと数秒〜数分で完了します。");
  }

  // 4. polling: 10 分まで、5 秒毎に inbox 確認、count-down 表示
  const startedAt = Date.now();
  const TIMEOUT_MS = 10 * 60 * 1000;
  let recoveryStr = null;
  let cancelled = false;

  // cancel button setup
  const cancelBtn = document.getElementById("dar-cancel-progress");
  const cancelHandler = () => { cancelled = true; };
  cancelBtn?.addEventListener("click", cancelHandler, { once: true });

  // count-down ticker
  const tickInterval = setInterval(() => {
    const remaining = TIMEOUT_MS - (Date.now() - startedAt);
    if (remaining <= 0) { clearInterval(tickInterval); return; }
    const m = Math.floor(remaining / 60000);
    const s = Math.floor((remaining % 60000) / 1000);
    if (countdownEl) countdownEl.textContent = `${m}:${s.toString().padStart(2, "0")}`;
  }, 1000);

  try {
    let pollCount = 0;
    while (Date.now() - startedAt < TIMEOUT_MS && !cancelled) {
      pollCount++;
      if (pollStatus) pollStatus.textContent = (i18n_t("app.device_add.poll_status_polling") || "承認確認中") + ` (${pollCount})`;
      await new Promise(r => setTimeout(r, 5000));
      if (cancelled) break;
      try {
        const inbox = await corpRelayInboxWithStateUI(ephemeral);
        const grant = (inbox?.items || []).find(it => it.kind === "recovery-grant");
        if (grant) {
          // ECIES decrypt
          const wrappedBytes = b64uDecode(grant.payload);
          const wrapped = JSON.parse(new TextDecoder().decode(wrappedBytes));
          const eciesPayload = {
            ephemeralPublicKey: b64uDecode(wrapped.ephemeralPublicKey),
            iv:                 b64uDecode(wrapped.iv),
            ciphertext:         b64uDecode(wrapped.ciphertext),
          };
          const { eciesDecrypt } = await import("/lib/vault-crypto.js?v=0972c87e");
          const ptBytes = await eciesDecrypt(ephemeral.eciesPrivateRaw, eciesPayload);
          const ptStr = new TextDecoder().decode(ptBytes);
          try {
            const obj = JSON.parse(ptStr);
            recoveryStr = obj?.recovery || ptStr;
          } catch {
            recoveryStr = ptStr;
          }
          try { await corpRelayAckWithStateUI(ephemeral, grant.id); } catch (e) { console.warn("ack failed:", e?.message); }
          break;
        }
      } catch (e) {
        console.warn("[device-add] inbox poll error:", e?.message);
      }
    }
  } finally {
    clearInterval(tickInterval);
  }

  if (cancelled) {
    toast(i18n_t("app.device_add.toast_cancelled") || "機種追加をキャンセルしました", "info", 4000);
    _routeOnStartup({ forcePicker: true });
    return;
  }
  if (!recoveryStr) {
    _dar_showError(i18n_t("app.device_add.poll_timeout") || "admin の承認待ちタイムアウト (10 分)。\nadmin に承認を依頼するか、再度コード発行してもらってください。");
    // form モードに戻す
    if (progressWrap) progressWrap.classList.add("hidden");
    if (formWrap) formWrap.classList.remove("hidden");
    return;
  }

  if (pollStatus) pollStatus.textContent = i18n_t("app.device_add.poll_status_received") || "Recovery 受信 → vault 開錠中…";

  // 5. profile 作成 + unlock + Passkey 登録
  try {
    const { createProfile, setActiveProfileId } = await import("/lib/profiles.js?v=3b8088da");
    const profile = createProfile({ kind: "corp", label: i18n_t("app.device_add.profile_label") || "会社" });
    setActiveProfileId(profile.id);
    const { vault, latestTxId } = await unlockWithPasswordAndRecovery(masterPw, recoveryStr);
    state.password = masterPw;
    state.vault = vault;
    state.latestTxId = latestTxId;
    state.readOnly = false;
    initSaveFlow();
    const _fu = _pkFollowup(null);   // 2 回目の認証の案内 (待ちの画面なので、 画面の上に出す)
    try {
      await addCredentialOnThisDevice(masterPw, displayName, { deferSave: true, ..._fu.opts });
      scheduleSave(state.vault);
      toast(i18n_t("app.device_add.toast_done") || "✅ 新端末を登録しました。次回からはマスターパスワード + Passkey で開錠できます", "ok", 8000);
    } catch (passkeyErr) {
      console.warn("[device-add] passkey register failed:", passkeyErr);
      const _fuText = passkeyFollowupFailedText(passkeyErr, i18n_t, "add");
      if (_fuText) toast(_fuText, "warn", 20000);
      else toast(i18n_t("app.toast.unlock_ok_passkey_failed") || "解錠成功。Passkey 登録は後で設定 → 「🔐 この端末の Passkey を登録」から行ってください", "warn", 10000);
    } finally {
      _fu.end();
    }
    // 2026-07-12: refreshHeader (= /api/balance) を await しない。遅い回線では
    //   数十秒かかり、解錠済みなのに vault 画面が出ないのはこれが原因だった。
    //   失敗時は retry (利用額行が空のままにならないように)。
    refreshHeaderWithRetry();
    renderList();
    showView("vault");
  } catch (e) {
    _dar_showError((i18n_t("app.device_add.unlock_failed") || "Vault 開錠失敗: ") + (e?.message || e) + "\n(マスターパスワードが違うか、Recovery と vault が一致しません)");
    if (progressWrap) progressWrap.classList.add("hidden");
    if (formWrap) formWrap.classList.remove("hidden");
  }
}

function _dar_showError(msg) {
  const errEl = document.getElementById("dar-error");
  if (errEl) {
    errEl.textContent = msg;
    errEl.classList.remove("hidden");
  } else {
    alert(msg);
  }
}


// 「削除」モード — picker 内
document.getElementById("picker-delete-mode-btn")?.addEventListener("click", async () => {
  const { listProfiles, deleteProfile } = await import("/lib/profiles.js?v=3b8088da");
  const profiles = listProfiles();
  if (profiles.length === 0) return;
  const labels = profiles.map((p, i) => `${i + 1}. ${displayLabel(p)} (${p.kind}${p.companyId ? " — " + p.companyId.slice(0,8) : ""})`).join("\n");
  const ans = window.prompt(
    (i18n_t("app.picker.delete_prompt") ||
     "削除するドライブの番号を入力してください (取消不能、localStorage の該当 namespace を全消去):\n\n") + labels,
    ""
  );
  if (!ans) return;
  const idx = parseInt(ans.trim(), 10) - 1;
  if (idx < 0 || idx >= profiles.length || isNaN(idx)) return;
  const target = profiles[idx];
  if (!confirm((i18n_t("app.picker.delete_confirm") || "本当に削除しますか? ") + target.label)) return;
  deleteProfile(target.id);
  toast(i18n_t("app.picker.delete_done") || "削除しました", "ok", 3000);
  // re-render
  _routeOnStartup();
});


/**
 * Phase 7.2-B (α): inline modal で新 Master password を入力させる。
 * password 型 input + 二重確認 + 8 文字バリデーション付き。
 *
 * @param {string} title       (heading text)
 * @param {string} hint        (subtitle text)
 * @returns {Promise<string|null>}  確定なら新 password、 キャンセルなら null
 */
// 新しいマスターを決める画面で選んだ紙の言語 (changePasswordUI に渡して、 マスターの写しに入れる)
let _lastPromptedMasterLang = null;
function _promptNewMasterPassword(title, hint) {
  // 2026-11-08: 新しいマスターもダイスの言葉 8 語だけで作る (設計書 6.5・6.7)。
  //   語を出す → 紙に書く (印刷も可) → 紙を見ながら 1 回打って確かめる → 「設定する」。
  return new Promise((resolve) => {
    const overlay = document.createElement("div");
    overlay.style.cssText = "position:fixed; inset:0; background:rgba(0,0,0,0.5); z-index:9999; display:flex; align-items:center; justify-content:center; padding:16px;";
    const box = document.createElement("div");
    box.style.cssText = "background:white; border-radius:12px; padding:20px; max-width:560px; width:100%; max-height:92vh; overflow:auto; box-shadow:0 8px 32px rgba(0,0,0,0.2); font-family:inherit;";
    const h = document.createElement("h3");
    h.style.cssText = "margin:0 0 8px; font-size:16px; font-weight:600;";
    h.textContent = title;
    const p = document.createElement("p");
    p.style.cssText = "margin:0 0 10px; font-size:13px; color:#555; line-height:1.5;";
    p.textContent = hint;
    const host = document.createElement("div");
    const errEl = document.createElement("p");
    errEl.style.cssText = "margin:8px 0 12px; color:#dc2626; font-size:12px; min-height:1.2em;";
    const row = document.createElement("div");
    row.style.cssText = "display:flex; gap:8px; justify-content:flex-end;";
    const cancelBtn = document.createElement("button");
    cancelBtn.type = "button";
    cancelBtn.style.cssText = "padding:8px 14px; border:1px solid #ccc; background:white; border-radius:6px; cursor:pointer; font-size:13px;";
    cancelBtn.textContent = i18n_t("app.button.cancel") || "キャンセル";
    const okBtn = document.createElement("button");
    okBtn.type = "button";
    okBtn.style.cssText = "padding:8px 14px; border:0; background:#2563eb; color:white; border-radius:6px; cursor:pointer; font-size:13px;";
    okBtn.textContent = i18n_t("app.button.set_master") || "設定する";
    row.append(cancelBtn, okBtn);
    box.append(h, p, host, errEl, row);
    overlay.appendChild(box);
    document.body.appendChild(overlay);
    let master = "";
    host.append(_diceIntroWithWhy("app.dice.change_intro"));
    const creator = mountMasterCreate(host, {
      tr: i18n_t,
      uiLang: i18n_getLang(),
      introKey: null, // 説明は上の行 (「なぜダイスの言葉なのか」のリンクつき)
      onConfirmed: (m) => { master = m; errEl.textContent = ""; },
      onInvalidate: () => { master = ""; },
      makeQrSvg: _makeMasterQrSvg,
      beforePrint: _beforePrint,
      print: _printMasterMemoNow,
      ..._MASTER_CREATE_EXTRAS,
    });
    function cleanup() { try { creator.destroy(); } catch {} master = ""; document.body.removeChild(overlay); }
    okBtn.addEventListener("click", () => {
      if (!master) { errEl.textContent = i18n_t("app.dice.need_confirm"); return; }
      const v = master;
      _lastPromptedMasterLang = creator.lang ?? null;   // マスターの写しに入れる言語
      cleanup(); resolve(v);
    });
    cancelBtn.addEventListener("click", () => { cleanup(); resolve(null); });
  });
}

(async function init() {
  // Phase 7.5: 起動時の await fetch("/api/status") を削除。
  //   bundlerReadBase は client のどこからも参照されない死にコード (self-hosted
  //   bundler 時代の遺物) であり、 この await が unlock UI の表示をゲートしていた。
  //   ネットワークがストールする端末では白画面が ~60 秒続く実害 (2026-07-12 実機で確認)。
  //   初期 view の表示は network に依存させないこと。

  // Phase 7.1-W: profile-aware routing
  //   0 profile          → signup (= 完全新規)
  //   1 profile + meta   → そのまま unlock
  //   1 profile no meta  → signup (= profile はあるが vault 未作成、稀)
  //   2+ profile         → picker (active 指定があってもユーザに確認させる)
  //   ただし URL に ?invite=... があれば「新会社 profile を作る」flow を提案
  await _routeOnStartup();

  // Phase 7.0w-W: 初回 attach (showView 内でも呼んでいるが、modal 等の動的に
  // 表示される password 入力にも漏らさず attach する保険)
  attachPasswordToggles();

  // Phase 7.0w-W: DOM 変化を監視して新規追加された password input にも自動 attach。
  // 設定モーダル等で動的に表示される input を取りこぼさないため。
  if (typeof MutationObserver !== "undefined") {
    const _pwObserver = new MutationObserver((mutations) => {
      for (const m of mutations) {
        for (const node of m.addedNodes) {
          if (node.nodeType === 1 && (
            node.matches?.('input[type="password"]') ||
            node.querySelector?.('input[type="password"]')
          )) {
            attachPasswordToggles();
            return;
          }
        }
      }
    });
    _pwObserver.observe(document.body, { childList: true, subtree: true });
  }
})();

// =====================================================================
// Pricing からの「#purchase=<packKey>」hash 受信 → unlock 後 auto checkout
//
// pricing.html で「このプランを購入」を押すと location.href = '/app.html#purchase=X'
// にリダイレクトされる。app.html ロード時に hash を保持しておき、unlock 完了
// 後に signedFetch /api/checkout を kick して Stripe URL に飛ばす。
// =====================================================================

let _pendingPurchasePack = null;

(function readPurchaseHashOnLoad() {
  const m = location.hash.match(/[#&]purchase=([A-Za-z0-9_-]+)/);
  if (m) {
    _pendingPurchasePack = decodeURIComponent(m[1]);
    // 履歴を汚さないため hash は除去
    history.replaceState(null, "", location.pathname + location.search);
    console.log("[purchase] queued from pricing.html:", _pendingPurchasePack);
  }
})();

async function tryConsumePendingPurchase() {
  if (!_pendingPurchasePack || !isUnlocked()) return false;
  _pendingPurchasePack = null;
  // Postpaid: pricing.html からの pack deep-link は廃止。互換のため、
  // hash が残っていた場合は後払いの購入モーダル (登録 or 精算) を開くだけ。
  window.openPurchasePackModal?.();
  return true;
}

// =====================================================================
// IAP (アプリ内課金) ブリッジ — iOS StoreKit / Android Play Billing
// =====================================================================
// 購入は環境で経路が分かれる:
//   - iOS 本体アプリ(WKWebView): StoreKit を native で実行(webkit.messageHandlers.arpassPurchase)。
//       Apple 規約上、アプリ内のデジタル課金は IAP 必須。Stripe は使わない。
//   - Android TWA: Digital Goods API + PaymentRequest(play.google.com/billing) を web で実行。
//   - それ以外(実 web): 従来どおり Stripe。
function _inIosApp() {
  try { return !!globalThis.webkit?.messageHandlers?.arpassAutofill; } catch { return false; }
}
function _hasIosPurchase() {
  try { return !!globalThis.webkit?.messageHandlers?.arpassPurchase; } catch { return false; }
}
function _hasAndroidBilling() {
  try {
    const mm = window.matchMedia;
    const inApp = mm && (mm("(display-mode: standalone)").matches || mm("(display-mode: fullscreen)").matches);
    return !!inApp && /Android/i.test(navigator.userAgent || "") && typeof window.getDigitalGoodsService === "function";
  } catch { return false; }
}

// iOS StoreKit: reqId で native へ依頼 → __arpassPurchaseResolve(reqId, {ok,signedTransaction,error}) で返る。
const _iosPurchasePending = new Map();
if (!globalThis.__arpassPurchaseResolve) {
  globalThis.__arpassPurchaseResolve = (reqId, result) => {
    const pend = _iosPurchasePending.get(reqId);
    if (!pend) return;
    _iosPurchasePending.delete(reqId);
    pend(result || {});
  };
}
function _iosStoreKitPurchase(productId) {
  return new Promise((resolve, reject) => {
    const reqId = "p" + Date.now() + Math.random().toString(36).slice(2, 8);
    _iosPurchasePending.set(reqId, (r) => {
      if (r.ok && r.signedTransaction) resolve({ signedTransaction: r.signedTransaction, transactionId: r.transactionId || null });
      else reject(new Error(r.error || "StoreKit purchase failed/cancelled"));
    });
    try { globalThis.webkit.messageHandlers.arpassPurchase.postMessage({ reqId, productId }); }
    catch (e) { _iosPurchasePending.delete(reqId); reject(e); }
    setTimeout(() => { if (_iosPurchasePending.has(reqId)) { _iosPurchasePending.delete(reqId); reject(new Error("StoreKit timeout")); } }, 180000);
  });
}

// iOS: web のサーバ付与が成功したら native に finish を依頼(消耗型を確定)
function _iosFinishPurchase(transactionId) {
  if (!transactionId) return;
  try { globalThis.webkit.messageHandlers.arpassPurchase.postMessage({ action: "finish", transactionId: String(transactionId) }); } catch (_) {}
}
// iOS: 起動時/割込の未完了取引を native が再配達 → 検証(冪等)＋付与成功で finish。
//   未解錠(署名不可)なら何もしない(次回再配達される)。
if (!globalThis.__arpassPurchaseRedeliver) {
  globalThis.__arpassPurchaseRedeliver = async (signedTransaction, transactionId) => {
    try {
      if (!isUnlocked || !isUnlocked()) return;     // 解錠後でないと signedFetch 不可
      await iapVerifyApple(signedTransaction);
      _iosFinishPurchase(transactionId);
      try { startBalancePolling(); } catch (_) {}
      try { toast(i18n_t("app.toast.purchase_ok") || "購入が完了しました", "ok", 8000); } catch (_) {}
    } catch (e) { console.warn("[iap] redeliver 付与失敗(次回再試行):", e?.message); }
  };
}

// Android Play Billing (Digital Goods API + PaymentRequest)
async function _androidPlayPurchase(pack) {
  const sku = pack.androidProductId;
  const svc = await window.getDigitalGoodsService("https://play.google.com/billing");
  // 前回の検証失敗などで未消費のまま Play 側に残った購入を先に処理する。
  // サーバ検証は付与後に consume するため、成功すれば「すでに所有」状態が解消し再購入可能になる。
  if (typeof svc.listPurchases === "function") {
    let owned = [];
    try { owned = await svc.listPurchases(); } catch (e) { console.warn("[iap] listPurchases 失敗:", e?.message); }
    let redeemedTarget = false;
    for (const p of (owned || [])) {
      try {
        await iapVerifyGoogle(p.itemId, p.purchaseToken); // 検証＋付与＋consume(サーバ側・冪等)
        if (p.itemId === sku) redeemedTarget = true;
      } catch (e) { console.warn("[iap] 未消費購入の再検証に失敗:", p.itemId, e?.message); }
    }
    if (redeemedTarget) return "redelivered"; // 既に所有分を処理済み → 新規購入は不要
  }
  const details = await svc.getDetails([sku]);
  if (!details || !details.length) throw new Error("Play 商品情報が取得できません: " + sku);
  const item = details[0];
  const req = new PaymentRequest(
    [{ supportedMethods: "https://play.google.com/billing", data: { sku } }],
    { total: { label: item.title || sku, amount: { currency: item.price.currency, value: item.price.value } } },
  );
  const resp = await req.show();
  const purchaseToken = resp.details?.purchaseToken;
  // 2026-07-12: complete() はブラウザ仕様で 60 秒以内必須。サーバ検証を待ってから
  //   呼ぶ旧実装は、遅い回線で InvalidStateError (complete too late) になっていた。
  //   購入は Play 側で確定済みで complete("fail") でも返金されない = 先に閉じてよい。
  //   検証が失敗/中断しても未消費購入として残り、次回の listPurchases 再検証で
  //   救済される (冪等)。
  try { await resp.complete("success"); } catch (_) {}
  await iapVerifyGoogle(sku, purchaseToken);   // サーバ検証＋付与(消耗は検証側で実施)
  return purchaseToken;
}

// Postpaid: 旧 pack 確認モーダルの「続ける」は後払い購入モーダルへ委譲 (deep-link 互換)
document.getElementById("purchase-confirm-go")?.addEventListener("click", () => {
  document.getElementById("purchase-confirm-bg")?.classList.add("hidden");
  window.openPurchasePackModal?.();
});

document.getElementById("purchase-confirm-cancel")?.addEventListener("click", () => {
  document.getElementById("purchase-confirm-bg").classList.add("hidden");
});

// =====================================================================
// パック選択モーダル (in-app purchase entry point)
//   - /pricing.html への navigate を完全に置き換え
//   - unlock 状態を保ったまま window.open(_blank) で Stripe を開く
//   - direct user click でないと popup block されるので、パックカードの
//     click handler 内で checkoutSessionUI + window.open を呼ぶ
// =====================================================================

// Postpaid (docs/postpaid-billing-design.md §2.4): 前払いパックは廃止。
// 商品は「登録料」と「精算 (IAP 固定額)」のみ。Web (Stripe) の精算は
// 任意額 (未払額ちょうど) なので商品定義不要。
const POSTPAID_REGISTRATION = {
  kind: "registration", jpy: 300,
  iosProductId: "io.arpass.registration", androidProductId: "registration_300",
};
const POSTPAID_SETTLE_PRODUCTS = [
  { jpy: 100, iosProductId: "io.arpass.settle.100", androidProductId: "settle_100" },
  { jpy: 200, iosProductId: "io.arpass.settle.200", androidProductId: "settle_200" },
  { jpy: 300, iosProductId: "io.arpass.settle.300", androidProductId: "settle_300" },
  { jpy: 400, iosProductId: "io.arpass.settle.400", androidProductId: "settle_400" },
  { jpy: 500, iosProductId: "io.arpass.settle.500", androidProductId: "settle_500" },
];

/** 未払額 (JPY) 以下の最大の IAP 精算商品を 1 つ返す (= 切り捨て保証)。 */
function _settleProductForOwed(owedJpy) {
  let best = null;
  for (const p of POSTPAID_SETTLE_PRODUCTS) {
    if (p.jpy <= owedJpy && (!best || p.jpy > best.jpy)) best = p;
  }
  return best;
}

window.openPurchasePackModal = function () {
  if (!isUnlocked()) {
    toast(i18n_t("app.error.unlock_failed"), "err");
    return;
  }
  const wrap = document.getElementById("purchase-pack-list");
  wrap.innerHTML = "";
  const lang = i18n_getLang();
  const isJa = (lang === "ja");

  // 法人の社員: 支払いは管理者のみ。購入カードは一切出さず案内のみ (steering 設計とも整合)
  if (state.corpEmployee) {
    const p = document.createElement("p");
    p.style.cssText = "font-size:13px; line-height:1.8; padding:14px; background:var(--paper); border-radius:10px; border:1px solid var(--line);";
    p.textContent = i18n_t("app.purchase.corp_employee_note");
    wrap.appendChild(p);
    document.getElementById("purchase-pack-bg").classList.remove("hidden");
    return;
  }
  const owedJpy = (typeof state.owedJpyApprox === "number")
    ? state.owedJpyApprox
    : Math.round(((state.owedUsdMicro || 0) / 1_000_000) * 154);
  const isNative = _inIosApp() || _hasAndroidBilling();

  const mkCard = ({ title, desc, price, disabled, onClick }) => {
    const card = document.createElement("button");
    card.type = "button";
    card.disabled = !!disabled;
    card.style.cssText = `
      display: grid; grid-template-columns: 1fr auto auto; gap: 10px; align-items: center;
      padding: 14px 16px; background: var(--paper); border: 1px solid var(--line);
      border-radius: 10px; cursor: ${disabled ? "default" : "pointer"}; text-align: left;
      opacity: ${disabled ? "0.55" : "1"};
      transition: background 0.15s, border-color 0.15s;
    `;
    if (!disabled) {
      card.onmouseenter = () => { card.style.background = "#F1F5F9"; };
      card.onmouseleave = () => { card.style.background = "var(--paper)"; };
    }
    card.innerHTML = `
      <div>
        <div style="font-size: 15px; font-weight: 600;">${title}</div>
        <div style="font-size: 11px; color: var(--muted); margin-top: 2px;">${desc}</div>
      </div>
      <div style="text-align: right;">
        <div style="font-size: 16px; font-weight: 700; color: var(--accent);">${price}</div>
      </div>
      <div style="font-size: 18px; color: var(--accent);">${disabled ? "" : "→"}</div>
    `;
    if (!disabled && onClick) card.addEventListener("click", () => onClick(card));
    wrap.appendChild(card);
    return card;
  };

  // 金額表示: 日本語のみ ¥、それ以外は USD (2026-07-08 決定)
  const JPY_RATE = 154;
  const fmtJpyAmount = (jpy) => isJa
    ? `¥${jpy.toLocaleString()}`
    : `$${(jpy / JPY_RATE).toFixed(2)}`;
  const owedAmountStr = isJa
    ? `¥${owedJpy.toLocaleString()}`
    : `$${((state.owedUsdMicro || 0) / 1_000_000).toFixed(2)}`;

  if (!state.registrationPaid) {
    // --- 登録料 (アカウント有効化) ---
    mkCard({
      title: i18n_t("app.purchase.registration_title"),
      desc: i18n_t("app.purchase.registration_desc"),
      price: isJa ? "¥300" : "$2",
      onClick: (card) => initiatePostpaidPurchase("registration", card),
    });
  } else {
    // --- 精算 (ご利用料金のお支払い) ---
    if (isNative) {
      const p = _settleProductForOwed(owedJpy);
      if (p) {
        mkCard({
          title: i18n_t("app.purchase.settle_title"),
          desc: i18n_t("app.purchase.settle_desc", { amount: owedAmountStr }),
          price: fmtJpyAmount(p.jpy),
          onClick: (card) => initiatePostpaidPurchase("settlement", card),
        });
      } else {
        mkCard({
          title: i18n_t("app.purchase.settle_title"),
          desc: i18n_t("app.purchase.settle_below_min_iap"),
          price: "—",
          disabled: true,
        });
      }
    } else {
      const MIN_WEB_JPY = 50;
      // 法人: 都度払いは「今月の枠を超えた分」のみ。枠内 (または繰越のみ) の間は
      // カードを無効表示し「次回の月額請求に合算」と案内する。
      const corpIncMicro = state.corpSubscriptionActive && (typeof state.corpIncludedJpy === "number")
        ? Math.round(state.corpIncludedJpy / JPY_RATE * 1_000_000) : 0;
      const corpManualBlocked = state.corpSubscriptionActive
        && ((state.corpMonthUsageUsdMicro || 0) < corpIncMicro);
      if (state.corpSubscriptionActive && corpManualBlocked && (state.owedUsdMicro || 0) > 0) {
        mkCard({
          title: i18n_t("app.purchase.settle_overage_title"),
          desc: i18n_t("app.purchase.corp_overage_on_invoice"),
          price: "—",
          disabled: true,
        });
      } else if (owedJpy >= MIN_WEB_JPY) {
        mkCard({
          // 法人 (admin) の未払 = 込み枠を超えた超過分のみ、という位置づけを明示
          title: state.corpSubscriptionActive
            ? i18n_t("app.purchase.settle_overage_title")
            : i18n_t("app.purchase.settle_title"),
          desc: i18n_t("app.purchase.settle_desc", { amount: owedAmountStr }),
          price: owedAmountStr,
          onClick: (card) => initiatePostpaidPurchase("settlement", card),
        });
      } else {
        mkCard({
          title: i18n_t("app.purchase.settle_title"),
          desc: i18n_t("app.purchase.settle_below_min_web"),
          price: "—",
          disabled: true,
        });
      }
    }
  }
  // --- 法人 / チーム (2d-lite): Web のみ申込可 (IAP なし — Enterprise Services 例外)。
  //     native では表示しない (steering 回避)。既に corp (契約済み/所属) なら出さない。
  const isCorpAlready = state.tier === "corp" || state.corpSubscriptionActive || !!(state._corpInfo?.member);
  if (!isNative && state.registrationPaid && !isCorpAlready) {
    mkCard({
      title: i18n_t("lp.pricing.corp_name"),
      desc: `${i18n_t("lp.pricing.corp_sub")} · ${i18n_t("lp.pricing.corp_desc_html").replace(/<br\s*\/?>/g, " ")}`,
      price: isJa ? "月額 ¥1,000" : "$6.50 / mo",
      onClick: (card) => initiatePostpaidPurchase("corp_subscription", card),
    });
  }

  // 「お支払いはいつでも」+「反映の目安時間」note
  const note = document.createElement("p");
  note.style.cssText = "font-size:12px; color:var(--muted); line-height:1.7; margin:12px 0 0; padding:10px 12px; background:var(--paper); border-radius:8px; border-left:3px solid var(--accent);";
  note.innerHTML = i18n_t("app.purchase.pay_anytime_html")
    + "<br><br>⏱ " + i18n_t("app.purchase.reflect_note_html");
  wrap.appendChild(note);

  document.getElementById("purchase-pack-bg").classList.remove("hidden");
};

/**
 * Postpaid 購入 (登録料 / 精算)。
 *   - iOS 殻: StoreKit 消耗型 → /api/iap/apple 検証
 *   - Android TWA: Play Billing → /api/iap/google 検証
 *   - Web: Stripe Checkout (金額はサーバ計算 — client は kind のみ送る)
 */
async function initiatePostpaidPurchase(kind, originBtnEl) {
  const owedJpy = (typeof state.owedJpyApprox === "number") ? state.owedJpyApprox : 0;
  const iapProduct = (kind === "registration")
    ? POSTPAID_REGISTRATION
    : (kind === "settlement" ? _settleProductForOwed(owedJpy) : null);

  // 法人サブスクは Web 専用 (native では modal に表示されないが二重ガード)
  if (kind === "corp_subscription" && (_inIosApp() || _hasAndroidBilling())) return;

  // --- IAP 分岐: iOS 本体 = StoreKit / Android TWA = Play Billing ---
  if (kind !== "corp_subscription" && _inIosApp()) {
    if (!_hasIosPurchase() || !iapProduct?.iosProductId) {
      toast(i18n_t("app.toast.update_app_for_purchase") || "購入にはアプリの更新が必要です", "err", 8000);
      return;
    }
    try {
      const { signedTransaction, transactionId } = await _iosStoreKitPurchase(iapProduct.iosProductId);
      await iapVerifyApple(signedTransaction);
      _iosFinishPurchase(transactionId);
      document.getElementById("purchase-pack-bg")?.classList.add("hidden");
      startBalancePolling(kind);
      toast(i18n_t("app.toast.purchase_ok") || "お支払いが完了しました", "ok", 8000);
    } catch (err) {
      console.error("StoreKit purchase failed:", err);
      toast(i18n_t("app.toast.purchase_failed", { reason: err.message ?? err }) || ("お支払いに失敗: " + (err.message ?? err)), "err", 8000);
    }
    return;
  }
  if (_hasAndroidBilling() && iapProduct?.androidProductId) {
    try {
      await _androidPlayPurchase(iapProduct);
      document.getElementById("purchase-pack-bg")?.classList.add("hidden");
      startBalancePolling(kind);
      toast(i18n_t("app.toast.purchase_ok") || "お支払いが完了しました", "ok", 8000);
    } catch (err) {
      console.error("Play purchase failed:", err);
      toast(i18n_t("app.toast.purchase_failed", { reason: err.message ?? err }) || ("お支払いに失敗: " + (err.message ?? err)), "err", 8000);
    }
    return;
  }
  // --- それ以外(実 web): Stripe ---
  if (originBtnEl) {
    originBtnEl.style.pointerEvents = "none";
    originBtnEl.style.opacity = "0.6";
  }
  // Safari 対策: 新タブは click と同期で開かないと popup block される (await 後は不可)。
  const stripeWin = window.open("", "_blank");
  try {
    const j = await checkoutSessionUI(kind, { locale: getStripeLocale(), currency: getStripeCurrency() });
    if (!j?.url) throw new Error("checkout response missing url");
    if (stripeWin) stripeWin.location.href = j.url;
    else window.location.href = j.url; // 空タブも開けなかった時は同タブ遷移
    startBalancePolling(kind);
    document.getElementById("purchase-pack-bg").classList.add("hidden");
    toast(i18n_t("app.toast.stripe_opened"), "ok", 12000);
  } catch (e) {
    if (stripeWin) stripeWin.close();
    if (e?.code === "already_paid") {
      state.registrationPaid = true;
      refreshHeader().catch(() => {});
      toast(i18n_t("app.toast.registration_already_paid"), "ok", 6000);
    } else if (e?.code === "below_minimum") {
      toast(i18n_t("app.purchase.settle_below_min_web"), "ok", 6000);
    } else {
      console.error("postpaid purchase failed:", e);
      toast(i18n_t("app.toast.checkout_failed", { reason: e.message ?? e }), "err", 8000);
    }
  } finally {
    if (originBtnEl) {
      originBtnEl.style.pointerEvents = "";
      originBtnEl.style.opacity = "";
    }
  }
}

document.getElementById("purchase-pack-cancel")?.addEventListener("click", () => {
  document.getElementById("purchase-pack-bg").classList.add("hidden");
});
document.getElementById("purchase-pack-bg")?.addEventListener("click", (e) => {
  if (e.target.id === "purchase-pack-bg") {
    document.getElementById("purchase-pack-bg").classList.add("hidden");
  }
});

/**
 * 残高 polling (新タブで決済中、本タブで credit 加算を待つ)。
 * 即時 + 5 秒ごとに /api/balance を確認 (タブ復帰時も即発火、429 時は指数バックオフ)、増えたら toast で通知。
 * 最大 3 分ポーリング、その後停止。
 */
let _balancePollTimer = null;     // 次の tick の setTimeout ハンドル
let _balancePollTick = null;      // 進行中の poll の即時 poll トリガ (visibilitychange 用)
let _balancePollGen = 0;          // poll 世代 — startBalancePolling 再呼び出しで旧 tick を無効化
function startBalancePolling(goal = null) {
  if (_balancePollTimer) { clearTimeout(_balancePollTimer); _balancePollTimer = null; }
  const myGen = ++_balancePollGen;
  // Phase 7.5e: Stripe 購入直後の startBalancePolling 開始時に balance cache を
  //   強制無効化。 これがないと過去 3 秒以内の getBalanceUI が返した stale
  //   credit promise を tick が掴んで、 webhook 着信を見逃す。
  try {
    import("/lib/vault-client.js?v=3b341042").then(({ invalidateBalanceCache }) => {
      invalidateBalanceCache?.();
    }).catch(() => {});
  } catch {}
  const startedAt = Date.now();
  // Phase 7.5g: estimatedWrites は「今日のレートでの書込み可能回数の見積もり」で、
  //   AR/USD レート変動でも揺らぐため purchase 検知の indicator には不適。
  //   balanceUsdMicro (= USD × 1e6 の生残高) を見る。 Stripe 増額・write 消費のみで
  //   動く monotonic な値なので、 Stripe 着信を確実に観測できる。
  // Postpaid: 決済反映は goal ごとに観測する。
  //   registration → registrationPaid が true に変わる
  //   settlement   → owedUsdMicro が初期値より減る
  const initialOwed = (typeof state.owedUsdMicro === "number") ? state.owedUsdMicro : 0;
  const initialRegPaid = !!state.registrationPaid;
  // 法人サブスク申込 (2d-lite) は webhook の createCompany 完了 = admin 昇格を待つ
  const expectAdmin = (goal === "corp_subscription");
  let creditsReflected = false;
  let adminPromoted = false;
  let _running = false;       // tick の再入防止
  let _lastPollAt = 0;        // 直近 poll 時刻 (visibilitychange デバウンス用)
  // Phase 7.5d: BASE_MS を 5s → 2.5s に短縮 (= 429 storm 対策で 5s に上げていたが、
  //   client side _balanceCache (3s TTL) + 指数バックオフ + 4s デバウンスで rate-limit は
  //   独立に防げる)。 Stripe webhook 着信を user 体感で「即」反映する。
  const BASE_MS = 2500;       // 基本ポーリング間隔 (2.5s)
  const MAX_MS = 30000;       // 429 / エラー時のバックオフ上限
  let _delay = BASE_MS;
  const _stopped = () =>
    myGen !== _balancePollGen                                  // 新しい poll が始まった
    || Date.now() - startedAt > 10 * 60_000                    // Phase 7.5e: 3 → 10 分 (webhook 遅延対策)
    || (expectAdmin ? adminPromoted : creditsReflected);       // 目標達成
  const _stop = () => {
    if (myGen !== _balancePollGen) return;  // 旧世代の tick — 現行 poll の timer は触らない
    if (_balancePollTimer) { clearTimeout(_balancePollTimer); _balancePollTimer = null; }
    _balancePollTick = null;
  };
  // 1 周期の処理。即時 1 回 → setTimeout 自走、 タブ復帰時にも発火する。
  //   429 / エラー時は次周期を指数バックオフ (BASE→×2→…→MAX) してサーバ負荷を抑える。
  const tick = async () => {
    if (_running) return;                    // 前の tick がまだ実行中
    if (_stopped()) { _stop(); return; }
    _running = true;
    _lastPollAt = Date.now();
    let hadError = false;
    try {
      // --- 目標 A: 決済反映 (postpaid — 1 回だけ) ---
      //   registration: registrationPaid の flip を観測
      //   settlement:   owedUsdMicro の減少を観測
      if (!creditsReflected) {
        const s = await getBalanceUI({ force: true });
        const newOwed = (typeof s.owedUsdMicro === "number") ? s.owedUsdMicro : null;
        const regPaidNow = !!s.registrationPaid;
        let reflected = false;
        if (goal === "registration") {
          reflected = !initialRegPaid && regPaidNow;
        } else if (goal === "settlement") {
          reflected = (newOwed !== null && newOwed < initialOwed);
        } else {
          reflected = (!initialRegPaid && regPaidNow) || (newOwed !== null && newOwed < initialOwed);
        }
        if (reflected) {
          creditsReflected = true;
          if (typeof s.estimatedWrites === "number") state.credits = s.estimatedWrites;
          if (newOwed !== null) state.owedUsdMicro = newOwed;
          if (typeof s.owedJpyApprox === "number") state.owedJpyApprox = s.owedJpyApprox;
          state.registrationPaid = regPaidNow;
          state.canWrite = s.canWrite !== false;
          state.writeBlockedReason = s.writeBlockedReason ?? null;
          await refreshHeader();
          if (goal === "registration") {
            toast(i18n_t("app.toast.registration_reflected"), "ok", 8000);
          } else {
            const settledUsd = Math.max(0, initialOwed - (newOwed ?? 0)) / 1_000_000;
            const lang = i18n_getLang();
            const amountStr = (lang === "ja")
              ? `¥${Math.round(settledUsd * 154).toLocaleString("ja-JP")}`
              : `$${settledUsd.toFixed(2)}`;
            toast(i18n_t("app.toast.settlement_reflected", { amount: amountStr }), "ok", 8000);
          }
        }
      }
      // --- 目標 B: admin 昇格検知 (Business/Family 購入時のみ、 1 回だけ) ---
      if (expectAdmin && !adminPromoted) {
        const freshCorpInfo = await corpInfoUI();
        state._corpInfo = freshCorpInfo;
        state._corpInfoChecked = true;
        if (freshCorpInfo?.member?.isAdmin) {
          adminPromoted = true;
          // admin に昇格 → vault.mode を admin に self-heal
          const v = currentVault();
          let healed = false;
          if (v && v.mode !== "admin") { v.mode = "admin"; healed = true; }
          if (v && v.companyId !== freshCorpInfo.member.companyId) {
            v.companyId = freshCorpInfo.member.companyId; healed = true;
          }
          // applyVaultModeUI と同じ配列/policy 初期化 (= renderAdminConsole /
          //   _processRecoveryDeposits が不整合にならないように)。
          if (v && !Array.isArray(v.employees)) { v.employees = []; healed = true; }
          if (v && !Array.isArray(v.additionalAdmins)) { v.additionalAdmins = []; healed = true; }
          if (v && !v.policy) {
            v.policy = { allowEmployeePasswordChange: false, requireRotateOnEmployeeLeave: true };
            healed = true;
          }
          if (healed) scheduleSave(v);
          // UX #117: profile.kind / companyId を更新して drive picker 表示も追従
          try {
            const profMod = await import("/lib/profiles.js?v=3b8088da");
            const activeId = profMod.getActiveProfileId();
            if (activeId) {
              profMod.updateProfile(activeId, {
                kind: "admin",
                companyId: freshCorpInfo.member.companyId,
              });
            }
          } catch (e) {
            console.warn("[balance-poll] profile.kind update failed:", e?.message);
          }
          // UI 更新: applyVaultModeUI を full 適用 (tab-admin 表示 / 購入 UI / banner 等を
          //   re-unlock と同じ状態に) + admin console 描画。
          try {
            await applyVaultModeUI();
            await renderAdminConsole();
          } catch (e) {
            console.warn("[balance-poll] admin UI render failed:", e?.message);
          }
          toast(i18n_t("app.toast.admin_unlocked") || "🎉 管理メニューが利用可能になりました", "ok", 12000);
        }
      }
    } catch (e) {
      // 429 (Too Many Requests) を含むエラー → 次周期をバックオフして storm を防ぐ。
      hadError = true;
      console.warn("[balance-poll] error, will back off:", e?.message || e);
    } finally { _running = false; }
    if (_stopped()) { _stop(); return; }
    // 成功 → BASE に戻す。 エラー (429 等) → 指数バックオフ。
    _delay = hadError ? Math.min(_delay * 2, MAX_MS) : BASE_MS;
    _balancePollTimer = setTimeout(tick, _delay);
  };
  // visibilitychange からの即時 poll トリガ。 直近 poll から間が空いている時だけ。
  _balancePollTick = () => {
    if (_running) return;
    if (Date.now() - _lastPollAt < 4000) return;          // デバウンス (4 秒)
    if (_balancePollTimer) { clearTimeout(_balancePollTimer); _balancePollTimer = null; }
    tick();
  };
  tick();  // 即時 1 回 (最初の周期を待たない)
}

// =====================================================================
// Arweave 保存ステータス 詳細モーダル (v5、外側暗号化対応)
//   - tx status バッジ <button> がクリックされると window.openTxDetailModal()
//     を呼ぶ
//   - モーダル内で status / size / 暗号化説明 / 技術リンクを表示
//   - リンクは disclaimer 付き details 内に格納 (誤クリック防止)
// =====================================================================

window.openTxDetailModal = async function (txid) {
  if (!txid) return;
  const bg = document.getElementById("tx-detail-bg");
  const txidEl = document.getElementById("tx-detail-txid");
  const linkVB = document.getElementById("tx-detail-link-viewblock");
  const linkT  = document.getElementById("tx-detail-link-turbo");
  const linkA  = document.getElementById("tx-detail-link-arweave");

  txidEl.value = txid;
  linkVB.href = `https://viewblock.io/arweave/tx/${txid}`;
  linkT.href  = `https://turbo-gateway.com/${txid}?t=${Date.now()}`;
  linkA.href  = `https://arweave.net/${txid}?t=${Date.now()}`;

  // 既知の status (キャッシュ) から初期表示
  renderTxDetailStatus(txStatusCache.get(txid), txid);
  bg.classList.remove("hidden");

  // 最新 status を取りに行く (UI ブロックしない)
  await refreshTxDetailModal(txid);
};

/**
 * 詳細モーダルが開いている状態で、status を再取得して
 *   - モーダル内表示を更新
 *   - txStatusCache を更新
 *   - ヘッダーバッジも refreshHeader() で再描画
 *   - confirmed (>= 2 confirms) でなければ scheduleTxStatusPoll を走らせる
 * を一括で行う。「🔄 今すぐ再確認」ボタンと openTxDetailModal の両方から呼ぶ。
 */
async function refreshTxDetailModal(txid) {
  const refreshBtn = document.getElementById("tx-detail-refresh");
  if (refreshBtn) {
    refreshBtn.disabled = true;
    refreshBtn.innerHTML = `<span class="spin"></span> ${i18n_t("app.tx.refresh_checking")}`;
  }
  try {
    // Phase 5.3-Y: 手動再確認は forceProbe で全 source 叩く (Turbo bundleId なし時も)
    const observedFresh = await getTxStatus(txid, { forceProbe: true });
    const fresh = _setStatusMonotonic(txid, observedFresh) ?? observedFresh;
    renderTxDetailStatus(fresh, txid);
    // ヘッダーバッジを最新に
    try { await refreshHeader(); } catch {}
    // 必要なら polling を再起動 (confirmed && >=2 conf なら停止)
    if (typeof scheduleTxStatusPoll === "function") scheduleTxStatusPoll(txid);
  } catch (e) {
    console.warn("refreshTxDetailModal failed:", e?.message ?? e);
    toast(i18n_t("app.toast.status_fetch_failed", { reason: e?.message ?? e }), "err");
  } finally {
    if (refreshBtn) {
      refreshBtn.disabled = false;
      refreshBtn.innerHTML = i18n_t("app.tx_detail.btn_refresh");
    }
  }
}

async function renderTxDetailStatus(status, txid) {
  const stateEl = document.getElementById("tx-detail-state");
  const timeEl = document.getElementById("tx-detail-time");
  const sizeEl = document.getElementById("tx-detail-size");
  if (!status) {
    stateEl.textContent = i18n_t("app.tx.checking_status");
    timeEl.textContent = "—";
  } else if (status.state === "bundling") {
    stateEl.innerHTML = i18n_t("app.tx.badge_bundling_html");
    timeEl.textContent = i18n_t("app.tx.bundling_explain");
  } else if (status.state === "pending") {
    stateEl.innerHTML = i18n_t("app.tx.badge_propagating_html");
    timeEl.textContent = i18n_t("app.tx.propagating_explain");
  } else if (status.state === "confirmed") {
    const conf = status.confirmations != null ? i18n_t("app.tx.confirmations_count", { n: status.confirmations }) : "—";
    const block = status.blockHeight ?? "?";
    stateEl.innerHTML = i18n_t("app.tx.badge_confirmed_html");
    timeEl.innerHTML = i18n_t("app.tx.confirmed_block_count", { block, conf });
  } else if (status.state === "not_found") {
    // Phase 5.3-X: 「Turbo 受領未配信」表現に変更
    stateEl.innerHTML = i18n_t("app.tx.badge_received_html");
    timeEl.innerHTML = i18n_t("app.tx.received_explain_html");
  } else if (status.state === "rate_limited") {
    stateEl.innerHTML = i18n_t("app.tx.badge_rate_limited_html");
    timeEl.textContent = i18n_t("app.tx.rate_limited_retry", { seconds: status.retryAfterSeconds ?? 60 });
  } else {
    stateEl.innerHTML = i18n_t("app.tx.badge_unknown_html");
    timeEl.textContent = status?.note ?? i18n_t("app.tx.unknown_explain");
  }
  // size 表示。Phase 5.1 で /api/balance に latestTxSize を持たせるよう
  // 拡張済み。getTxStatus は size を返さない (= GraphQL で取れない) ので、
  // 元 app の state.balanceCache か、開いているなら getBalanceUI 経由で取得する。
  let sizeText = "—";
  try {
    if (typeof getBalanceUI === "function") {
      const bal = await getBalanceUI();
      if (bal?.latestTxId === txid && typeof bal.latestTxSize === "number") {
        const kb = (bal.latestTxSize / 1024).toFixed(1);
        sizeText = `${bal.latestTxSize.toLocaleString()} bytes (${kb} KB)`;
      }
    }
  } catch { /* balance fetch 失敗時は dash 維持 */ }
  sizeEl.innerHTML = i18n_t("app.tx.size_label_html", { size: sizeText });
}

document.getElementById("tx-detail-close")?.addEventListener("click", () => {
  document.getElementById("tx-detail-bg").classList.add("hidden");
});
document.getElementById("tx-detail-refresh")?.addEventListener("click", () => {
  const txid = document.getElementById("tx-detail-txid")?.value;
  if (txid) refreshTxDetailModal(txid);
});
document.getElementById("tx-detail-bg")?.addEventListener("click", (e) => {
  if (e.target.id === "tx-detail-bg") {
    document.getElementById("tx-detail-bg").classList.add("hidden");
  }
});
document.getElementById("tx-detail-copy")?.addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText(document.getElementById("tx-detail-txid").value);
    toast(i18n_t("app.toast.txid_copied"), "ok");
  } catch {
    toast(i18n_t("app.toast.clipboard_access_denied"), "err");
  }
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") {
    const bg = document.getElementById("tx-detail-bg");
    if (bg && !bg.classList.contains("hidden")) bg.classList.add("hidden");
  }
});

// =====================================================================
// QR スキャナ — 4 つの Recovery 入力欄から共通利用
//   - .qr-scan-btn[data-target="<input id>"] が押されたら Recovery を読む
//   - BarcodeDetector → 失敗時 jsQR の順で試す (qr.js が制御)
//   - 入力欄に流し込んだら自動で focus、change/input イベントも発火
//   - 不正値 (RS1- で始まらない等) は入れず、エラー toast
// =====================================================================
let _qrScanAbort = null;

// 読み取り画面の状態 (overlay の data-state):
//   "checking" … カメラがあるかを調べている (映像の枠はまだ出さない)
//   "camera"   … カメラを起動中・映像あり (映像と読み取り枠を出す)
//   "nocam"    … カメラが使えない (映像を隠し、 「画像から読む」 だけで続ける)
// 文はどれも利用者向けの言葉。 ブラウザが返す英語の理由 (NotFoundError など) は画面に出さない。
function _qrScanSetState(state, key) {
  const overlay = document.getElementById("qr-scan-overlay");
  const status  = document.getElementById("qr-scan-status");
  if (overlay && state) overlay.dataset.state = state;
  if (status && key) status.textContent = i18n_t(key);
}

// カメラを起動する前に、 この端末にカメラがあるかを調べる。 "none" ならカメラを起動しない (許可の窓も出さない)。
//   - enumerateDevices は許可の前でも、 カメラがあれば videoinput を 1 件返す (名前は空)。
//     一覧が空のとき (何も見せないブラウザがある) と iPhone / iPad (カメラは必ずある) は、 カメラを試す。
//   - permissions.query は文を選ぶためだけに使う ("granted" なら「起動しています」、 それ以外は許可の案内)。
//     "denied" でも getUserMedia を試す (すぐ NotAllowedError で返るので、 誤判定でカメラを失わない)。
async function _qrCameraPrecheck() {
  const md = navigator.mediaDevices;
  if (!md || typeof md.getUserMedia !== "function") return "none";
  const within = (p) => Promise.race([p, new Promise((r) => setTimeout(() => r(null), 1500))]);
  try {
    if (typeof md.enumerateDevices === "function" && !_isIosWeb()) {
      const list = await within(md.enumerateDevices());
      if (Array.isArray(list) && list.length > 0 && !list.some((d) => d && d.kind === "videoinput")) return "none";
    }
  } catch { /* 分からないときはカメラを試す */ }
  try {
    const p = await within(navigator.permissions?.query?.({ name: "camera" }));
    if (p?.state === "granted") return "granted";
  } catch { /* camera を問えないブラウザもある */ }
  return "prompt";
}

// getUserMedia などの失敗を、 利用者向けの文の鍵に変える
function _qrCameraErrorKey(err) {
  const n = err?.name || "";
  if (n === "NotAllowedError" || n === "SecurityError" || n === "PermissionDeniedError") return "app.qr_scan.status_camera_denied";
  if (n === "NotFoundError" || n === "DevicesNotFoundError" || n === "OverconstrainedError" || n === "NotSupportedError" || n === "TypeError") return "app.qr_scan.status_no_camera";
  return "app.qr_scan.status_camera_failed";   // NotReadableError (ほかのアプリが使っている) など
}

// onScanned を渡すと Recovery 用の処理の代わりにそれを呼ぶ (TOTP の otpauth・マスターの QR・端末追加コード)
async function openQrScanForTarget(targetInputId, onScanned = null) {
  const overlay = document.getElementById("qr-scan-overlay");
  const video   = document.getElementById("qr-scan-video");

  // Abort any previous scan still in flight
  if (_qrScanAbort) _qrScanAbort.abort();
  _qrScanAbort = new AbortController();
  const signal = _qrScanAbort.signal;

  _qrScanSetState("checking", "app.qr_scan.status_loading");
  overlay.classList.remove("hidden");

  try {
    // Phase 7.5ZU: camera + 画像ファイル の両方で受付。 カメラが使えなくても閉じない (画像で続ける)
    const text = await scanQrCombined(video, { signal });
    closeQrScan();
    if (onScanned) onScanned(text);
    else handleScannedRecovery(text, targetInputId);
  } catch (e) {
    if (e?.name === "AbortError") return;   // キャンセル・閉じた (closeQrScan 済み)
    console.error("[qr-scan] failed:", e);
    closeQrScan();
    toast(i18n_t("app.toast.qr_scan_failed", { reason: e?.message || String(e) }), "err");
  }
}

function closeQrScan() {
  if (_qrScanAbort) {
    _qrScanAbort.abort();
    _qrScanAbort = null;
  }
  document.getElementById("qr-scan-overlay").classList.add("hidden");
  // Phase 7.5ZU: file picker のリスナをクリーンアップ
  const fileInput = document.getElementById("qr-scan-image-file");
  if (fileInput && fileInput._currentHandler) {
    fileInput.removeEventListener("change", fileInput._currentHandler);
    fileInput._currentHandler = null;
    fileInput.value = "";
  }
}

/**
 * Phase 7.5ZU: camera 起動 と 画像ファイル選択 を並行で待ち、 先に来た QR を返す。
 *
 * 2026-11-16: カメラが使えないとき (無い・拒否・ほかのアプリが使っている・API が無い) は、
 *   理由が何であっても reject しない。 映像を隠して状態の文を変え、 画像の選択を待ち続ける
 *   (前は NotAllowedError のときだけで、 カメラの無い VM では画面が閉じて画像から読めなかった)。
 *   画像に QR が無いときも閉じずに、 別の画像を選べるようにする。
 *   reject するのは signal が abort されたとき (キャンセル・閉じた) の AbortError だけ。
 *
 * @param {HTMLVideoElement} videoEl
 * @param {{ signal?: AbortSignal }} opts
 * @returns {Promise<string>}
 */
async function scanQrCombined(videoEl, opts = {}) {
  const ctrl = new AbortController();
  if (opts.signal) {
    if (opts.signal.aborted) ctrl.abort();
    else opts.signal.addEventListener("abort", () => ctrl.abort(), { once: true });
  }
  const signal = ctrl.signal;
  const fileInput = document.getElementById("qr-scan-image-file");

  return new Promise((resolve, reject) => {
    let settled = false;

    const finish = (err, text) => {
      if (settled) return;
      settled = true;
      if (fileInput && fileInput._currentHandler) {
        fileInput.removeEventListener("change", fileInput._currentHandler);
        fileInput._currentHandler = null;
        fileInput.value = "";
      }
      if (!signal.aborted) ctrl.abort();   // カメラを止める
      if (err) reject(err);
      else resolve(text);
    };

    if (signal.aborted) { finish(new DOMException("Scan aborted", "AbortError")); return; }
    signal.addEventListener("abort", () => finish(new DOMException("Scan aborted", "AbortError")), { once: true });

    // File 側
    if (fileInput) {
      const handler = async (e) => {
        const file = e.target.files?.[0];
        if (!file || settled) return;
        _qrScanSetState(null, "app.qr_scan.status_reading_image");
        try {
          const text = await scanQrFromImage(file);
          finish(null, text);
        } catch (err) {
          if (settled) return;
          console.warn("[qr-scan] no readable QR in the chosen image:", err?.message || err);
          _qrScanSetState(null, "app.qr_scan.status_image_failed");
          try { fileInput.value = ""; } catch { /* 同じ画像を選び直せるように */ }
        }
      };
      fileInput._currentHandler = handler;
      fileInput.addEventListener("change", handler);
    }

    // Camera 側
    (async () => {
      const cam = await _qrCameraPrecheck();
      if (settled) return;
      if (cam === "none") {
        _qrScanSetState("nocam", "app.qr_scan.status_no_camera");
        return;   // カメラは起動しない。 画像の選択を待つ
      }
      // 許可の窓はブラウザ (または OS) のもので、 言語はブラウザの表示言語になる。 先にこちらの言葉で案内する
      _qrScanSetState("camera", cam === "granted" ? "app.qr_scan.status_loading" : "app.qr_scan.status_permission");
      try {
        const text = await scanQrFromCamera(videoEl, {
          signal,
          onStarted: () => { if (!settled) _qrScanSetState("camera", "app.qr.point_at_frame"); },
        });
        finish(null, text);
      } catch (err) {
        if (settled || err?.name === "AbortError") return;
        console.warn("[qr-scan] camera unavailable; image picker still available:", err?.name || "", err?.message || err);
        _qrScanSetState("nocam", _qrCameraErrorKey(err));
      }
    })();
  });
}

function handleScannedRecovery(text, targetInputId) {
  // 軽い形式チェック (細かい妥当性は呼び出し先のクライアントで再検証される)
  const cleaned = (text || "").trim().toUpperCase();
  if (!cleaned.startsWith("RS1-")) {
    toast(i18n_t("app.toast.qr_invalid_secret"), "err");
    return;
  }
  const input = document.getElementById(targetInputId);
  if (!input) return;
  input.value = cleaned;
  input.dispatchEvent(new Event("input", { bubbles: true }));
  input.dispatchEvent(new Event("change", { bubbles: true }));
  input.focus();
  toast(i18n_t("app.toast.recovery_scanned"), "ok");
}

// イベント委譲: どの .qr-scan-btn が押されても 1 か所で受ける
document.addEventListener("click", (e) => {
  const btn = e.target?.closest?.(".qr-scan-btn");
  if (!btn) return;
  e.preventDefault();
  const targetId = btn.getAttribute("data-target");
  if (!targetId) return;
  openQrScanForTarget(targetId);
});

// Phase 6.7-5: data-action 属性付き要素の click を delegation で受ける。
// 動的生成 HTML (purchaseCtaHtml / creditBadgeHtml / renderStorageUsageHtml /
// renderTxStatusHtml 等) に inline onclick を書くと CSP で blocked になるため、
// data-action="..." を付けてここで一括 dispatch する。
document.addEventListener("click", (e) => {
  const el = e.target?.closest?.("[data-action]");
  if (!el) return;
  const action = el.getAttribute("data-action");
  switch (action) {
    case "open-purchase-modal":
      e.preventDefault();
      window.openPurchasePackModal?.();
      break;
    case "open-tx-detail": {
      e.preventDefault();
      const txid = el.getAttribute("data-txid");
      if (txid) window.openTxDetailModal?.(txid);
      break;
    }
    case "show-alert": {
      e.preventDefault();
      const msg = el.getAttribute("data-alert-msg");
      if (msg) {
        // HTML で escape された &amp; / &quot; を元に戻す
        const decoded = msg.replace(/&quot;/g, '"').replace(/&amp;/g, "&");
        alert(decoded);
      }
      break;
    }
    default:
      // 未知の data-action は無視 (将来追加分の forward compat)
      break;
  }
});

// キャンセルボタン
document.getElementById("qr-scan-cancel")?.addEventListener("click", closeQrScan);
// 「画像から読む」 は label なので、 キーボードの Enter / Space でもファイルの選択を開く
document.querySelector('label[for="qr-scan-image-file"]')?.addEventListener("keydown", (e) => {
  if (e.key === "Enter" || e.key === " ") {
    e.preventDefault();
    document.getElementById("qr-scan-image-file")?.click();
  }
});

// Esc キーでもキャンセル可能
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !document.getElementById("qr-scan-overlay").classList.contains("hidden")) {
    closeQrScan();
  }
});

// =====================================================================
// Phase 6.3 v2: Slot-based Corporate UI handlers
//
// Server has no PII (no labels). Admin's labels live in admin's vault under
// `corpSlots: { [slotId]: {label, addedAt} }` and merged client-side at render.
// =====================================================================

function _corpShow(stateId) {
  for (const id of ["corp-loading", "corp-none", "corp-member", "corp-admin"]) {
    const el = document.getElementById(id);
    if (el) el.classList.toggle("hidden", id !== stateId);
  }
}

function _corpMsg(elemId, text, kind = "ok") {
  const el = document.getElementById(elemId);
  if (!el) return;
  el.textContent = text;
  el.style.color = kind === "err" ? "#DC2626" : "#059669";
  el.classList.remove("hidden");
  setTimeout(() => el.classList.add("hidden"), 6000);
}

function _corpFmtDate(iso) {
  if (!iso) return "—";
  try { return new Date(iso).toISOString().slice(0, 10); }
  catch { return iso; }
}

// Read admin's per-slot labels from vault.corpSlots (no server roundtrip)
function _readSlotLabels() {
  const v = (typeof currentVault === "function") ? currentVault() : null;
  return (v && v.corpSlots && typeof v.corpSlots === "object") ? v.corpSlots : {};
}

// Persist a label change to admin's vault
async function _setSlotLabel(slotId, label) {
  const addedAt = new Date().toISOString();
  // ラベルだけをその場で書き込む (書き込み待ちのほかの変更は待ちのまま残す)
  await writeOnlyNow((v) => {
    if (!v.corpSlots) v.corpSlots = {};
    if (label) v.corpSlots[slotId] = { label, addedAt: v.corpSlots[slotId]?.addedAt || addedAt };
    else delete v.corpSlots[slotId];
  }, currentVault());
}

async function loadCorpInfo() {
  _corpShow("corp-loading");
  let info;
  try { info = await corpInfoUI(); }
  catch (e) {
    const root = document.getElementById("sec-corp");
    if (root) root.style.display = "none";
    return;
  }
  const root = document.getElementById("sec-corp");
  if (root) root.style.display = "";

  if (!info.member) { _corpShow("corp-none"); return; }

  if (info.member.isAdmin && info.admin) {
    _corpShow("corp-admin");
    document.getElementById("corp-admin-id").textContent = info.member.companyId;
    document.getElementById("corp-admin-count").textContent = `${info.admin.currentSlots} / ${info.admin.maxSlots}`;

    const labels = _readSlotLabels();
    const tbl = document.getElementById("corp-slots-table");
    if (!tbl) return;

    const rows = info.admin.slots.map(s => {
      const labelData = labels[s.slotId];
      const labelText = labelData?.label || "";
      const labelDisplay = labelText
        ? `<span style="font-weight:600;">${escape(labelText)}</span>`
        : `<span style="color:var(--muted); font-style:italic;" data-i18n="app.corp.label_unnamed">(無名)</span>`;

      let statusBadge, actions;
      if (s.isAdmin) {
        statusBadge = `<span style="color:#5B21B6; font-weight:600;" data-i18n="app.corp.status_admin">👑 管理者 (あなた)</span>`;
        actions = "";
      } else if (s.status === "active") {
        statusBadge = `<span style="color:#059669;" data-i18n="app.corp.status_active">🟢 使用中</span>`;
        actions = `<button class="btn-outline" data-action="rename" data-slot="${escape(s.slotId)}" style="padding:4px 10px; font-size:12px;">${i18n_t("app.corp.btn_rename") || "ラベル"}</button>
                   <button class="btn-outline" data-action="revoke" data-slot="${escape(s.slotId)}" style="padding:4px 10px; font-size:12px; color:#DC2626; border-color:#FCA5A5;">${i18n_t("app.corp.btn_revoke") || "切断"}</button>`;
      } else if (s.status === "pending") {
        statusBadge = `<span style="color:#F59E0B;" data-i18n="app.corp.status_pending">🟡 招待中</span>
                      <div style="font-family:ui-monospace,monospace; font-size:11px; color:#5B21B6; word-break:break-all; margin-top:2px;">${escape(s.code)}</div>
                      <div style="font-size:11px; color:var(--muted); margin-top:2px;">${i18n_t("app.corp.label_expiry") || "有効期限"}: ${_corpFmtDate(s.codeExpiry)}</div>`;
        actions = `<button class="btn-outline" data-action="rename" data-slot="${escape(s.slotId)}" style="padding:4px 10px; font-size:12px;">${i18n_t("app.corp.btn_rename") || "ラベル"}</button>
                   <button class="btn-outline" data-action="copy" data-code="${escape(s.code)}" style="padding:4px 10px; font-size:12px;">📋</button>
                   <button class="btn-outline" data-action="regenerate" data-slot="${escape(s.slotId)}" style="padding:4px 10px; font-size:12px;">${i18n_t("app.corp.btn_regenerate") || "再発行"}</button>
                   <button class="btn-outline" data-action="revoke" data-slot="${escape(s.slotId)}" style="padding:4px 10px; font-size:12px; color:#DC2626; border-color:#FCA5A5;">${i18n_t("app.corp.btn_revoke") || "削除"}</button>`;
      } else {
        statusBadge = `<span style="color:var(--muted);">${escape(s.status)}</span>`;
        actions = "";
      }

      return `<div style="display:grid; grid-template-columns: 1fr 1.4fr auto; gap:8px; padding:8px 0; border-bottom:1px solid var(--line); align-items:center;">
        <div>${labelDisplay}<div style="font-size:10px; color:var(--muted); font-family:ui-monospace,monospace;">${escape(s.slotId)}</div></div>
        <div>${statusBadge}</div>
        <div style="display:flex; gap:4px; flex-wrap:wrap; justify-content:flex-end;">${actions}</div>
      </div>`;
    });

    tbl.innerHTML = rows.join("");

    // Wire button handlers
    tbl.querySelectorAll('button[data-action="rename"]').forEach(btn => {
      btn.addEventListener("click", async () => {
        const slotId = btn.dataset.slot;
        const cur = _readSlotLabels()[slotId]?.label || "";
        const next = prompt(i18n_t("app.corp.prompt_label") || "Slot のラベル (空欄で削除):", cur);
        if (next === null) return;
        try {
          await _setSlotLabel(slotId, next.trim() || null);
          _corpMsg("corp-admin-msg", i18n_t("app.corp.toast_label_saved") || "ラベルを保存しました", "ok");
          await loadCorpInfo();
        } catch (e) { _corpMsg("corp-admin-msg", e.message, "err"); }
      });
    });

    tbl.querySelectorAll('button[data-action="copy"]').forEach(btn => {
      btn.addEventListener("click", async () => {
        try { await navigator.clipboard.writeText(btn.dataset.code); _corpMsg("corp-admin-msg", i18n_t("app.corp.toast_code_copied") || "コードをコピーしました", "ok"); }
        catch { _corpMsg("corp-admin-msg", "clipboard error", "err"); }
      });
    });

    tbl.querySelectorAll('button[data-action="regenerate"]').forEach(btn => {
      btn.addEventListener("click", async () => {
        if (!confirm(i18n_t("app.corp.confirm_regenerate") || "コードを再生成します。古いコードは即無効になります。")) return;
        btn.disabled = true;
        try {
          await corpSlotRegenerateUI(btn.dataset.slot);
          _corpMsg("corp-admin-msg", i18n_t("app.corp.toast_regenerated") || "再生成しました", "ok");
          await loadCorpInfo();
        } catch (e) { _corpMsg("corp-admin-msg", e.message, "err"); }
        finally { btn.disabled = false; }
      });
    });

    tbl.querySelectorAll('button[data-action="revoke"]').forEach(btn => {
      btn.addEventListener("click", async () => {
        const slotId = btn.dataset.slot;
        const labelText = _readSlotLabels()[slotId]?.label || `slot ${slotId}`;
        if (!confirm((i18n_t("app.corp.confirm_revoke") || "「{label}」を切断/削除します。続行しますか?").replace("{label}", labelText))) return;
        btn.disabled = true;
        try {
          await corpSlotRevokeUI(slotId);
          // Also delete vault label
          await _setSlotLabel(slotId, null);
          _corpMsg("corp-admin-msg", i18n_t("app.corp.toast_revoked") || "切断しました", "ok");
          await loadCorpInfo();
        } catch (e) { _corpMsg("corp-admin-msg", e.message, "err"); }
        finally { btn.disabled = false; }
      });
    });

    return;
  }

  // Member (non-admin)
  _corpShow("corp-member");
  document.getElementById("corp-member-id").textContent = info.member.companyId;
  document.getElementById("corp-member-slot").textContent = info.member.slotId;
}

document.getElementById("corp-join-btn")?.addEventListener("click", async () => {
  const codeEl = document.getElementById("corp-join-code");
  const code = (codeEl?.value || "").trim().toUpperCase();
  if (!code) { _corpMsg("corp-join-msg", i18n_t("app.corp.err_code_required") || "招待コードを入力してください", "err"); return; }
  const btn = document.getElementById("corp-join-btn");
  btn.disabled = true;
  try {
    await corpJoinUI(code);
    // Phase 6.4.1: 会社に参加 → tier が "corp::companyId" に変わる
    await refreshTierQualifier().catch(() => {});
    _corpMsg("corp-join-msg", i18n_t("app.corp.toast_joined") || "会社に参加しました", "ok");
    if (codeEl) codeEl.value = "";
    await loadCorpInfo();
  } catch (e) { _corpMsg("corp-join-msg", e.message || "join failed", "err"); }
  finally { btn.disabled = false; }
});

document.getElementById("corp-leave-btn")?.addEventListener("click", async () => {
  if (!confirm(i18n_t("app.corp.confirm_leave") || "会社から離脱します。次回の書込み課金は個人 wallet から発生します。続行しますか?")) return;
  const btn = document.getElementById("corp-leave-btn");
  btn.disabled = true;
  try {
    await corpLeaveUI();
    // Phase 6.4.1: 離脱 → tier が個人 (paid/free) に戻る
    await refreshTierQualifier().catch(() => {});
    _corpMsg("corp-leave-msg", i18n_t("app.corp.toast_left") || "会社から離脱しました", "ok");
    await loadCorpInfo();
  } catch (e) { _corpMsg("corp-leave-msg", e.message || "leave failed", "err"); }
  finally { btn.disabled = false; }
});

document.getElementById("corp-slot-create-btn")?.addEventListener("click", async () => {
  const labelEl = document.getElementById("corp-new-slot-label");
  const label = (labelEl?.value || "").trim();
  const btn = document.getElementById("corp-slot-create-btn");
  btn.disabled = true;
  try {
    const r = await corpSlotCreateUI();
    if (label) await _setSlotLabel(r.slotId, label);
    _corpMsg("corp-admin-msg", (i18n_t("app.corp.toast_slot_created") || "新規 slot 発行: ") + r.code, "ok");
    if (labelEl) labelEl.value = "";
    await loadCorpInfo();
  } catch (e) { _corpMsg("corp-admin-msg", e.message || "create failed", "err"); }
  finally { btn.disabled = false; }
});


// =====================================================================
// Phase 7.0d-e: Records (電子書類保管) UI
// =====================================================================
//
// view-vault 内のタブ navigation (Passwords / Records) と、
// records アップロード modal、一覧 rendering を扱う。
//
// records は state.vault.records.active に格納される。検索や訂正/削除は
// 後 phase で実装。MVP は create + list + detail プレビューのみ。

// ---- Tab navigation ---------------------------------------------------
function _switchVaultTab(name) {
  const passTab = document.getElementById("tab-passwords");
  const recTab  = document.getElementById("tab-records");
  const adminTab = document.getElementById("tab-admin");
  const passContent = document.getElementById("vault-tab-content-passwords");
  const recContent  = document.getElementById("vault-tab-content-records");
  const adminContent = document.getElementById("vault-tab-content-admin");
  if (!passTab || !recTab || !passContent || !recContent) return;

  const active = (el) => {
    if (!el) return;
    el.style.borderBottomColor = "var(--accent)";
    el.style.opacity = "1";
    el.setAttribute("aria-selected", "true");
    el.classList.add("active");
  };
  const inactive = (el) => {
    if (!el) return;
    el.style.borderBottomColor = "transparent";
    el.style.opacity = "0.65";
    el.setAttribute("aria-selected", "false");
    el.classList.remove("active");
  };
  const hideContent = (el) => { if (el) el.classList.add("hidden"); };
  const showContent = (el) => { if (el) el.classList.remove("hidden"); };

  if (name === "records") {
    active(recTab); inactive(passTab); inactive(adminTab);
    hideContent(passContent); showContent(recContent); hideContent(adminContent);
    renderRecordsList();
  } else if (name === "admin") {
    active(adminTab); inactive(passTab); inactive(recTab);
    hideContent(passContent); hideContent(recContent); showContent(adminContent);
    renderAdminConsole();
  } else {
    active(passTab); inactive(recTab); inactive(adminTab);
    hideContent(recContent); hideContent(adminContent); showContent(passContent);
  }
}

document.getElementById("tab-passwords")?.addEventListener("click", () => _switchVaultTab("passwords"));
document.getElementById("tab-records")?.addEventListener("click",   () => _switchVaultTab("records"));
document.getElementById("tab-admin")?.addEventListener("click",     () => _switchVaultTab("admin"));

// =====================================================================
// Phase 7.1-F: Admin console
// =====================================================================

/**
 * Admin console を render する (= tab-admin が clicked time)。
 * - company info 表示
 * - admin-invite-btn handler 経由で slot-create を叩く
 * - admin-inbox-list を /api/corp/admin/inbox から取得して描画
 * - admin-employees-list を session.vault.employees から描画
 */
async function renderAdminConsole() {
  if (!isAdminMode()) {
    // 安全弁: business / personal mode の人が誤って admin tab を踏んだら戻す
    _switchVaultTab("passwords");
    return;
  }

  const v = currentVault();

  // Phase 7.2-B (α): 自社の corpKeypair を未保持なら自動 setup
  //   未 setup の状態だと社員が server-pubkey を取得できず signup 失敗するので、
  //   admin が admin tab に入った時点で常に確認 + 必要なら生成 + upload + escrow。
  //   通常は alreadyExisted=true で即 return、 初回だけ生成 + saveVault が走る。
  if (v?.companyId) {
    try {
      const r = await ensureAdminCorpKeypair();
      if (r?.justCreated) {
        console.log("[admin] corpKeypair v" + r.version + " を生成しました (= 社員 signup 可能になりました)");
        // simple toast 風通知 (admin tab に何か表示する場所があれば差し込む)
        const nameEl = document.getElementById("admin-company-name");
        if (nameEl && !nameEl.dataset.keypairNotice) {
          nameEl.dataset.keypairNotice = "1";
          const notice = document.createElement("div");
          notice.style.cssText = "margin-top:8px;padding:6px 10px;background:#e7f5ff;border:1px solid #6dc7e0;border-radius:6px;font-size:12px;color:#0a4d63";
          notice.textContent = "🔐 会社の暗号鍵 v" + r.version + " を生成しました";
          nameEl.parentElement?.appendChild(notice);
        }
        // audit push
        _auditPushEvent({
          action: "corp-keypair-uploaded",
          details: { companyId: v.companyId, version: r.version, initial: true }
        }).catch(() => {});
      } else if (r?.missingEscrow) {
        console.warn("[admin] 自端末に corpKeypair private が無い (= 別端末で生成済?)。 会社運用に支障あり");
      }
    } catch (e) {
      console.error("[admin] ensureAdminCorpKeypair failed:", e?.message ?? e);
      alert("会社の暗号鍵セットアップに失敗: " + (e?.message || e) + "\n\n社員の招待 / signup が動作しない可能性があります。");
    }
  }

  // 1. Company info
  const nameEl = document.getElementById("admin-company-name");
  const idEl   = document.getElementById("admin-company-id");
  if (nameEl) nameEl.textContent = v?.companyName || v?.companyId || "—";
  if (idEl)   idEl.textContent   = v?.companyId || "—";

  // 2. Employees list — Phase 7.1-P: corp/info の server-side member 一覧と
  //    vault.employees の Recovery 保管状況を merge して描画
  //    Phase 7.2-B v2.6 #131: listActiveEmployees / listPendingEmployees も並列取得して
  //      「壊れた member」 (= slot active なのに corp:<cid>:member:<pkH> 不在) を検出。
  try {
    const [info, activeRes, pendingRes] = await Promise.allSettled([
      corpInfoUI(),
      listActiveEmployees(),
      listPendingEmployees(),
    ]);
    const infoVal = info.status === "fulfilled" ? info.value : null;
    if (infoVal) state._corpInfo = infoVal;
    const activePkSet = new Set((activeRes.status === "fulfilled" ? activeRes.value : []).map(m => m.pkHash));
    const pendingPkSet = new Set((pendingRes.status === "fulfilled" ? pendingRes.value : []).map(m => m.pkHash));
    _renderAdminEmployeesList(v?.employees || [], infoVal, { activePkSet, pendingPkSet });
  } catch (e) {
    console.warn("[admin] corp/info failed (rendering vault.employees only):", e?.message);
    _renderAdminEmployeesList(v?.employees || [], null);
  }

  // Phase 7.2-B (α): 旧 design の inbox / recovery-deposit 処理は廃止
  //   - _refreshAdminInbox: 機種追加コード方式の admin auto-approve が α では機能しない
  //     (= admin が社員 Recovery を保管していない)
  //   - _processRecoveryDeposits: 社員から admin への ECIES relay は α では送信されない
  //   関数自体は残置 (= #65 cleanup で削除予定)

// Phase 7.2-B v2: K1 buttons bind (idempotent)
  const k1GenBtn = document.getElementById("admin-k1-generate-btn");
  if (k1GenBtn && !k1GenBtn.dataset.bound) {
    k1GenBtn.dataset.bound = "1";
    k1GenBtn.addEventListener("click", () => _onAdminK1Generate().catch(console.error));
  }
  const k1RotBtn = document.getElementById("admin-k1-rotate-btn");
  if (k1RotBtn && !k1RotBtn.dataset.bound) {
    k1RotBtn.dataset.bound = "1";
    k1RotBtn.addEventListener("click", () => _onAdminK1Rotate().catch(console.error));
  }
  const k1DistBtn = document.getElementById("admin-k1-distribute-btn");
  if (k1DistBtn && !k1DistBtn.dataset.bound) {
    k1DistBtn.dataset.bound = "1";
    k1DistBtn.addEventListener("click", () => _onAdminK1Distribute().catch(console.error));
  }

  // Phase 7.2-A: Render network policy input from cached corp info
  _renderAdminNetPolicy();

  // Phase 7.2-B v2: K1 配布 UI を render
  _renderAdminK1Section().catch((e) => console.error("[admin-k1]", e));

  // Phase 7.2-B v2.6 #132: K1 配布の完全自動化 — admin 画面開いた瞬間に pending member
  //   居れば自動 distribute (= ボタン押下不要)。 ZK 維持: client-side で wrap、
  //   server は ECIES blob を中継するのみ。
  //   admin K1 未生成の場合は skip (= admin が手動で 'K1 を生成' を押すまで何もしない)。
  // Phase 7.3-A.9 hotfix: 初期 burst 後 (= 2s delay) に発火、 rate-limit 回避
  setTimeout(async () => {
    try {
      const status = currentAdminK1Status();
      if (!status?.hasK1) return;  // K1 未生成なので skip
      const _offboarded = _offboardedPkSet();
      const pending = (await listPendingEmployees())
        .filter((m) => !_offboarded.has(m.pkHash));
      if (!pending || pending.length === 0) return;  // 配布対象なし (退社直後の stale を除外済)
      // Phase 7.3-A.10 #169-followup: 配布完了後に renderAdminConsole() が
      //   この setTimeout を再 arm し、 KV 伝播遅延 (flapping) で同じ pending が
      //   再出現 → 再配布 → toast / K1 ボタンが点滅するループになっていた。
      //   直近の自動配布から 30s 以内は自動配布を抑止する (手動ボタンは別経路で常時可)。
      if (Date.now() - _lastAutoK1DistributeAt < 30_000) return;
      _lastAutoK1DistributeAt = Date.now();
      console.log(`[admin-auto-k1] ${pending.length} 名の K1 未配布社員を自動配布`);
      const results = await distributeK1ToAllPendingSafe(_offboarded);
      const okCount = results.filter(r => r.ok).length;
      const failCount = results.length - okCount;
      if (okCount > 0) {
        toast(`🎉 新規社員 ${okCount} 名に K1 を自動配布しました` + (failCount > 0 ? ` (${failCount} 名失敗)` : ""), "ok", 10000);
        await _renderAdminK1Section();
        // employees list 再描画 (active 扱いに更新)
        renderAdminConsole().catch(() => {});
        // #428: badge も refresh
        _updateAdminTabBadge().catch(() => {});
      } else if (failCount > 0) {
        console.warn("[admin-auto-k1] 全配布失敗:", results);
      }
    } catch (e) {
      const msg = String(e?.message || "");
      if (msg.includes("429") || msg.toLowerCase().includes("rate")) {
        // rate-limit (429) は無視。 admin が手動で配布ボタン押せば動く。
        console.log("[admin-auto-k1] rate-limited; retry on next admin tab open or manual button click");
      } else {
        console.warn("[admin-auto-k1] auto-distribute failed (non-fatal):", e?.message);
      }
    }
  }, 2000);
}

/**
 * Phase 7.2-B v2.1: K1 配布管理 UI を render する。
 *   - vault.k1Current (= admin の K1) の存在 + version 表示
 *   - K1 履歴 (k1History) 表示 + 各エントリに 🗑️ 削除 button
 *   - pending 社員数を fetch して 📤 配布 button 表示
 *   - 既存 K1 がある場合は 🔄 rotate button 表示
 */
// 退社処理直後の KV (eventual consistency) 伝播遅延で、 revokeSlot が削除済みの
//   member レコードが listPendingEmployees に一時的に残り、 退社者が「未配布社員」
//   として K1 配布ボタン / 自動配布の対象に出てしまう。 直近退社した pkHash を
//   grace 期間 (KV 伝播待ち) のあいだ pending 判定から除外する。
const _recentlyOffboarded = new Map();  // pkHash -> offboarded timestamp(ms)
const _OFFBOARD_GRACE_MS = 90_000;
// Phase 7.3-A.10 #169-followup: 自動 K1 配布の自己ループ抑止用スロットル。
let _lastAutoK1DistributeAt = 0;
function _markOffboarded(pkHash) {
  if (pkHash) _recentlyOffboarded.set(pkHash, Date.now());
}
function _isRecentlyOffboarded(pkHash) {
  const t = _recentlyOffboarded.get(pkHash);
  if (t === undefined) return false;
  if (Date.now() - t > _OFFBOARD_GRACE_MS) { _recentlyOffboarded.delete(pkHash); return false; }
  return true;
}
function _offboardedPkSet() {
  const set = new Set();
  for (const pk of [..._recentlyOffboarded.keys()]) {
    if (_isRecentlyOffboarded(pk)) set.add(pk);
  }
  return set;
}

/**
 * Phase 7.x #428: 管理 tab nav の右側に pending 社員数 badge を表示。
 * admin 解錠時 + auto-distribute 後 + manual K1 配布後 などで refresh する。
 */
async function _updateAdminTabBadge() {
  const tab = document.getElementById("tab-admin");
  if (!tab || tab.classList.contains("hidden")) return;  // 非 admin or DOM 不在
  let count = 0;
  try {
    const _offboarded = _offboardedPkSet();
    const pending = (await listPendingEmployees())
      .filter((m) => !_offboarded.has(m.pkHash));
    count = pending?.length || 0;
  } catch (e) {
    console.warn("[admin-tab-badge] listPendingEmployees failed:", e?.message);
    return;
  }
  // 既存 badge 削除 (= idempotent)
  const existing = tab.querySelector(".admin-pending-badge");
  if (existing) existing.remove();
  if (count > 0) {
    const badge = document.createElement("span");
    badge.className = "admin-pending-badge";
    badge.textContent = String(count);
    badge.style.cssText = "display:inline-flex; align-items:center; justify-content:center; min-width:18px; height:18px; padding:0 5px; margin-left:6px; background:#DC2626; color:#fff; border-radius:9px; font-size:11px; font-weight:700; vertical-align:middle;";
    badge.title = `${count} ${i18n_t("app.admin.pending_badge_title") || "名の未配布社員"}`;
    tab.appendChild(badge);
  }
}

async function _renderAdminK1Section() {
  const stateEl = document.getElementById("admin-k1-state");
  const genBtn  = document.getElementById("admin-k1-generate-btn");
  const rotBtn  = document.getElementById("admin-k1-rotate-btn");
  const distBtn = document.getElementById("admin-k1-distribute-btn");
  const histDetails = document.getElementById("admin-k1-history-details");
  const histCountEl = document.getElementById("admin-k1-history-count");
  const histListEl  = document.getElementById("admin-k1-history-list");
  const errEl   = document.getElementById("admin-k1-error");
  const resEl   = document.getElementById("admin-k1-result");
  if (!stateEl || !genBtn || !distBtn) return;

  errEl?.classList.add("hidden");
  resEl?.classList.add("hidden");

  const status = currentAdminK1Status();
  const v = currentVault();
  const hasK1 = !!status.hasK1;

  if (!hasK1) {
    stateEl.textContent = "未生成";
    stateEl.style.color = "#B45309";
    genBtn.style.display = "";
    if (rotBtn) rotBtn.style.display = "none";
    distBtn.style.display = "none";
    if (histDetails) histDetails.style.display = "none";
    return;
  }

  stateEl.textContent = `✅ 生成済 (current: v${status.k1Version})`;
  stateEl.style.color = "#047857";
  genBtn.style.display = "none";
  if (rotBtn) rotBtn.style.display = "";

  // History 表示
  const history = Array.isArray(v?.k1History) ? v.k1History : [];
  if (history.length > 0 && histDetails && histListEl) {
    histDetails.style.display = "";
    if (histCountEl) histCountEl.textContent = String(history.length);
    histListEl.innerHTML = "";
    for (const entry of history) {
      const row = document.createElement("div");
      row.style.cssText = "display: flex; align-items: center; gap: 8px; padding: 4px 6px; background: #F9FAFB; border-radius: 4px;";
      const dateStr = entry.retiredAt ? new Date(entry.retiredAt).toLocaleString("ja-JP") : "—";
      row.innerHTML = `<span style="flex: 0 0 60px; font-weight: 600;">v${entry.version}</span>` +
        `<span style="flex: 1; opacity: 0.7;">退役: ${dateStr}</span>`;
      const delBtn = document.createElement("button");
      delBtn.className = "btn-outline";
      delBtn.style.cssText = "padding: 2px 8px; font-size: 11px; color: #DC2626; border-color: #FCA5A5;";
      delBtn.textContent = "🗑️ 削除";
      delBtn.addEventListener("click", () => _onAdminK1DeleteHistory(entry.version));
      row.appendChild(delBtn);
      histListEl.appendChild(row);
    }
  } else if (histDetails) {
    histDetails.style.display = "none";
  }

  // Pending 社員数
  try {
    const pending = (await listPendingEmployees())
      .filter((m) => !_isRecentlyOffboarded(m.pkHash));
    if (pending.length === 0) {
      distBtn.style.display = "none";
    } else {
      distBtn.style.display = "";
      distBtn.textContent = `📤 ${pending.length} 名の未配布社員に K1 を配布`;
    }
  } catch (e) {
    // Phase 7.3-A.10 #169-followup: pending 取得が失敗 (KV 伝播揺らぎ / 429 等) した
    //   ときにボタンを投機的に表示すると、 成功時の「0 名 → 非表示」と交互になり点滅する。
    //   取得失敗時はボタンの表示状態を一切変更しない (= 直前の確定状態を維持)。
    console.warn("[admin-k1] pending fetch failed (ボタン状態は維持):", e?.message);
  }
}

async function _onAdminK1Rotate() {
  const errEl = document.getElementById("admin-k1-error");
  const resEl = document.getElementById("admin-k1-result");
  const btn   = document.getElementById("admin-k1-rotate-btn");
  if (!btn) return;
  if (!confirm("K1 を新 version に rotate します。 既存 K1 は履歴に保管され、 全 active 社員に新 K1 が自動で再配布されます。\n\n続行しますか？\n(rotate 後、 各社員は次回ログイン時に最新 K1 を取得します。 admin 自身の過去レコードは別途「再暗号化」が必要です)")) return;
  // K1 の rotate はドライブ全体をその場で書き込む (書き込み待ちの変更も入る) ので、待ちがあれば先に確かめる
  if (!(await confirmWriteWithPending("app.write_confirm.what_admin_keys"))) return;
  errEl?.classList.add("hidden");
  resEl?.classList.add("hidden");
  btn.disabled = true;
  btn.textContent = "rotate 中…";
  try {
    const r = await rotateOrCreateAdminK1();
    markVaultWritten(state.vault);
    if (resEl) {
      resEl.classList.remove("hidden");
      let _msg = `🔄 K1 を v${r.k1Version} に rotate しました (履歴サイズ: ${r.historySize})。`;
      if (r.distributedCount > 0) {
        _msg += ` ${r.distributedCount} 名の active 社員に新 K1 を再配布済。`;
      } else if (r.activeMemberCount === 0) {
        _msg += ` active 社員が居ないためローカルのみ更新 (社員加入時に最新 K1 が配布されます)。`;
      }
      if (r.skippedNoPubkey > 0) {
        _msg += ` ⚠️ ${r.skippedNoPubkey} 名は emp_pubkey 未登録で配布スキップ。`;
      }
      resEl.textContent = _msg;
    }
    _auditPushEvent({ action: "admin-k1-rotated", details: { version: r.k1Version, historySize: r.historySize } }).catch(() => {});
    btn.disabled = false;
    btn.textContent = "🔄 K1 を rotate (新 version 生成)";
    await _renderAdminK1Section();
  } catch (e) {
    console.error("[admin-k1-rotate]", e);
    if (errEl) {
      errEl.classList.remove("hidden");
      errEl.textContent = "❌ " + (e?.message || e);
    }
    btn.disabled = false;
    btn.textContent = "🔄 K1 を rotate (新 version 生成)";
  }
}

async function _onAdminK1DeleteHistory(version) {
  const errEl = document.getElementById("admin-k1-error");
  const resEl = document.getElementById("admin-k1-result");
  if (!confirm(`K1 v${version} を履歴から削除します。\n\nこの version で暗号化された社員の過去レコードは、 今後配布できなくなります (= 当該社員がまだ移行していない場合、 復号不能)。\n\n続行しますか？`)) return;
  if (!(await confirmWriteWithPending("app.write_confirm.what_admin_keys"))) return;
  errEl?.classList.add("hidden");
  resEl?.classList.add("hidden");
  try {
    const r = await deleteAdminK1FromHistory(version);
    markVaultWritten(state.vault);
    if (resEl) {
      resEl.classList.remove("hidden");
      resEl.textContent = `🗑️ K1 v${r.removedVersion} を履歴から削除しました。 残り ${r.remainingCount} 件`;
    }
    _auditPushEvent({ action: "admin-k1-history-deleted", details: { version } }).catch(() => {});
    await _renderAdminK1Section();
  } catch (e) {
    console.error("[admin-k1-del]", e);
    if (errEl) {
      errEl.classList.remove("hidden");
      errEl.textContent = "❌ " + (e?.message || e);
    }
  }
}

/** 社員一覧から呼ぶ: 特定社員に過去 K1 を再配布 */
async function _onAdminK1RestoreToMember(targetPkHash) {
  const v = currentVault();
  const history = Array.isArray(v?.k1History) ? v.k1History : [];
  if (history.length === 0) {
    alert("過去 K1 が履歴にありません。");
    return;
  }
  const versions = history.map((e) => e.version).sort((a, b) => b - a);
  const verStr = prompt(`配布する過去 K1 の version を入力してください。\n利用可能: ${versions.join(", ")}\n\n社員: ${targetPkHash.slice(0, 16)}...`, String(versions[0]));
  if (!verStr) return;
  const version = parseInt(verStr, 10);
  if (!history.some((e) => e.version === version)) {
    alert(`version ${version} は履歴にありません`);
    return;
  }
  try {
    const r = await restorePastK1ToMember(targetPkHash, version);
    alert(`✅ v${version} を社員に配布しました (14 日有効)。`);
    _auditPushEvent({ action: "admin-k1-restored-to-member", details: { version, targetPkHash } }).catch(() => {});
  } catch (e) {
    console.error("[admin-k1-restore]", e);
    alert("❌ " + (e?.message || e));
  }
}
if (typeof window !== "undefined") {
  window._onAdminK1RestoreToMember = _onAdminK1RestoreToMember;
}


async function _onAdminK1Generate() {
  const errEl = document.getElementById("admin-k1-error");
  const resEl = document.getElementById("admin-k1-result");
  const btn   = document.getElementById("admin-k1-generate-btn");
  if (!btn) return;
  errEl?.classList.add("hidden");
  resEl?.classList.add("hidden");
  btn.disabled = true;
  btn.textContent = "生成中…";
  try {
    const r = await generateAndSaveAdminK1();
    if (resEl) {
      resEl.classList.remove("hidden");
      resEl.textContent = `✅ K1 を生成して vault に保存しました (version: ${r.k1Version})。 続けて社員に配布できます。`;
    }
    _auditPushEvent({ action: "admin-k1-generated", details: { version: r.k1Version } }).catch(() => {});
    // Phase 7.2-B v2.5 hotfix: button 状態を明示的に戻す (= _renderAdminK1Section が失敗しても button 復旧)
    btn.disabled = false;
    btn.textContent = "🎲 K1 を生成して保存";
    // re-render
    try {
      await _renderAdminK1Section();
    } catch (rerr) {
      console.error("[admin-k1-gen] _renderAdminK1Section failed (UI 更新だけ失敗、 K1 自体は保存済):", rerr);
    }
  } catch (e) {
    console.error("[admin-k1-gen]", e);
    if (errEl) {
      errEl.classList.remove("hidden");
      errEl.textContent = "❌ " + (e?.message || e);
    }
    btn.disabled = false;
    btn.textContent = "🎲 K1 を生成して保存";
  }
}

async function _onAdminK1Distribute() {
  const errEl = document.getElementById("admin-k1-error");
  const resEl = document.getElementById("admin-k1-result");
  const btn   = document.getElementById("admin-k1-distribute-btn");
  if (!btn) return;
  errEl?.classList.add("hidden");
  resEl?.classList.add("hidden");
  btn.disabled = true;
  btn.textContent = "配布中…";
  try {
    const results = await distributeK1ToAllPendingSafe();
    const okCount = results.filter(r => r.ok).length;
    const failCount = results.length - okCount;
    if (resEl) {
      resEl.classList.remove("hidden");
      resEl.textContent = `✅ 配布完了: ${okCount} 名成功` + (failCount > 0 ? ` / ${failCount} 名失敗` : "");
    }
    _auditPushEvent({
      action: "admin-k1-distributed",
      details: { okCount, failCount, total: results.length }
    }).catch(() => {});
    await _renderAdminK1Section();
    // employees list も再描画 (status="active" に変わったので)
    renderAdminConsole().catch(() => {});
  } catch (e) {
    console.error("[admin-k1-dist]", e);
    if (errEl) {
      errEl.classList.remove("hidden");
      errEl.textContent = "❌ " + (e?.message || e);
    }
    btn.disabled = false;
    btn.textContent = "📤 未配布社員に K1 を配布";
  }
}

/**
 * Phase 7.1-P: vault.employees (= Recovery 保管済の社員) と server-side slots
 *   (corp/info → admin.slots[]) を merge して一覧描画する。
 *
 * 各 slot について:
 *   - vault.employees に該当 pkHash あり → "✅ Recovery 取り込み済"
 *   - vault.employees に未登録          → "⚠ Recovery 未取り込み (社員に再送信を依頼)"
 *
 * これにより admin は server-side membership と Recovery deposit の同期状況を
 * 一覧で確認でき、未取り込みの社員に再 deposit を促せる。
 */
function _renderAdminEmployeesList(employees, corpInfo, healthData = {}) {
  const listEl = document.getElementById("admin-employees-list");
  const emptyEl = document.getElementById("admin-employees-empty");
  if (!listEl) return;
  // Phase 7.2-B v2.6 #131: server-side member health 情報。 渡されない場合は legacy 表示。
  const activePkSet = healthData.activePkSet || null;
  const pendingPkSet = healthData.pendingPkSet || null;
  Array.from(listEl.children).forEach(c => { if (c !== emptyEl) c.remove(); });

  // Build server-side slots list (= non-admin members)
  const slots = (corpInfo?.admin?.slots || []).filter(s => !s.isAdmin && s.status === "active" && s.usedByPkHash);
  const empsByPk = new Map((employees || []).map(e => [e.publicKeyHash, e]));

  // Union: 各 server slot を 1 row + (server slot に居ない vault.employee は orphan として末尾追加)
  const rows = [];
  for (const slot of slots) {
    const emp = empsByPk.get(slot.usedByPkHash);
    // Phase 7.2-B (α): active slot は全て「在籍中」 扱い (= Recovery deposit 概念無し)
    rows.push({ slot, emp, source: "deposited" });
    if (emp) empsByPk.delete(slot.usedByPkHash);
  }
  // Orphan vault.employees (= corp/info に該当 slot 無し、退社済等)
  for (const emp of empsByPk.values()) {
    rows.push({ slot: null, emp, source: "orphan" });
  }

  if (rows.length === 0) {
    if (emptyEl) emptyEl.classList.remove("hidden");
    return;
  }
  if (emptyEl) emptyEl.classList.add("hidden");

  for (const { slot, emp, source } of rows) {
    const row = document.createElement("div");
    row.style.cssText = "display:flex; align-items:center; justify-content:space-between; padding:8px 10px; border:1px solid var(--line); border-radius:6px; font-size:13px; gap:8px;";
    let nameHtml, statusHtml, idHtml;
    if (source === "deposited") {
      // Phase 7.2-B (α): emp が無い (vault.employees に保存していない) 場合は slot ID + pkHash で識別
      // #166: admin が招待時に付けた slot ラベル (社員名) を最優先で表示する。
      const _slotLabel = slot?.slotId ? (_readSlotLabels()[slot.slotId]?.label || "") : "";
      const displayName = _slotLabel || emp?.displayName || emp?.userId || ("社員 " + (slot.slotId || ""));
      nameHtml = `<span style="font-weight:600;">${escapeHtml(displayName)}</span>` +
                 (emp?.email ? `<span style="opacity:0.6; margin-left:6px;">(${escapeHtml(emp.email)})</span>` : "");
      // Phase 7.2-B (α): 「📲 機種追加コード」 ボタンは廃止 (旧 design で admin が Recovery
      //   を保管していた前提の機能、 α では社員自身が Recovery を持つので不要)。
      // Phase 7.2-B v2.6 #131: server-side health badge — pubkey 未登録 / K1 未配布 を可視化。
      const slotPk = slot.usedByPkHash || emp?.publicKeyHash || "";
      let healthBadge = `<span style="color:#10B981; font-size:12px;">✅ ${i18n_t("app.admin.emp_status.active_alpha") || "在籍中"}</span>`;
      if (activePkSet || pendingPkSet) {
        if (activePkSet?.has(slotPk)) {
          healthBadge = `<span style="color:#10B981; font-size:12px;">✅ ${i18n_t("app.admin.emp_status.active_alpha") || "在籍中"} (K1 配布済)</span>`;
        } else if (pendingPkSet?.has(slotPk)) {
          healthBadge = `<span style="color:#F59E0B; font-size:12px;">⏳ K1 配布待ち</span>`;
        } else {
          healthBadge = `<span style="color:#DC2626; font-size:12px;">⚠ 未活性化 (社員ログイン未完了 — 退社処理推奨)</span>`;
        }
      }
      statusHtml = healthBadge +
                   ` <button type="button" class="btn-outline emp-rename-btn" ` +
                   `data-slot-id="${escapeHtml(slot.slotId)}" ` +
                   `data-current="${escapeHtml(_slotLabel)}" ` +
                   `style="margin-left:8px; font-size:11px; padding:2px 8px;">` +
                   `${i18n_t("app.admin.btn_rename_emp") || "✏️ 名前"}</button>` +
                   ` <button type="button" class="btn-outline emp-offboard-btn" ` +
                   `data-slot-id="${escapeHtml(slot.slotId)}" ` +
                   `data-pk-hash="${escapeHtml(slotPk)}" ` +
                   `data-display-name="${escapeHtml(displayName)}" ` +
                   `style="margin-left:8px; font-size:11px; padding:2px 8px; color:#991B1B; border-color:#FCA5A5;">` +
                   `${i18n_t("app.admin.btn_offboard") || "🔴 退社処理"}</button>`;
      idHtml = `<code style="font-size:10px; opacity:0.4;">${escapeHtml((emp?.publicKeyHash || slot.usedByPkHash || "").slice(0, 12))}…</code>`;
    } else if (source === "pending") {
      nameHtml = `<span style="font-weight:600; opacity:0.7;">${i18n_t("app.admin.emp_pending_name_alpha") || "(社員 — 未参加)"}</span>` +
                 `<span style="opacity:0.5; margin-left:6px;">slot ${escapeHtml(slot.slotId)}</span>`;
      statusHtml = `<span style="color:#F59E0B; font-size:12px;">📤 ${i18n_t("app.admin.emp_status.invited_alpha") || "招待コード送付済 (未参加)"}</span>` +
                   ` <button type="button" class="btn-outline emp-revoke-btn" data-slot-id="${escapeHtml(slot.slotId)}" ` +
                   `style="margin-left:8px; font-size:11px; padding:2px 8px;">${i18n_t("app.admin.btn_revoke_reinvite") || "🔄 取り消して再招待"}</button>`;
      idHtml = `<code style="font-size:10px; opacity:0.4;">${escapeHtml((slot.usedByPkHash || "").slice(0, 12))}…</code>`;
    } else {
      // orphan
      nameHtml = `<span style="font-weight:600; opacity:0.5;">${escapeHtml(emp.displayName || emp.userId)}</span>` +
                 `<span style="opacity:0.5; margin-left:6px;">(${i18n_t("app.admin.emp_orphan") || "離脱済"})</span>`;
      statusHtml = `<span style="color:#94A3B8; font-size:12px;">— ${i18n_t("app.admin.emp_status.orphan_alpha") || "離脱済"}</span>`;
      idHtml = `<code style="font-size:10px; opacity:0.4;">${escapeHtml((emp.publicKeyHash || "").slice(0, 12))}…</code>`;
    }
    row.innerHTML = `
      <div style="flex:1; min-width:0;">${nameHtml}<br>${statusHtml}</div>
      ${idHtml}
    `;
    listEl.appendChild(row);
  }

  // Phase 7.1-AC: "📲 機種追加コード" ボタン handler — admin が完全 lockout 救済用コード発行
  listEl.querySelectorAll(".emp-device-add-btn").forEach(btn => {
    btn.addEventListener("click", async () => {
      const pkHash = btn.dataset.pkHash;
      const displayName = btn.dataset.displayName || "(社員)";
      if (!pkHash) return;
      const autoApprove = confirm(
        i18n_t("app.admin.confirm_device_add_auto", { name: displayName })
      );
      btn.disabled = true;
      const orig = btn.textContent;
      btn.textContent = i18n_t("app.admin.btn_issuing") || "発行中…";
      try {
        const res = await corpAdminDeviceAddCodeCreateUI({ empPkHash: pkHash, autoApprove });
        // Phase 7.2-E.4a: audit (機種追加コード発行) — code 自体は audit に残さない
        _auditPushEvent({ action: "device-add-code-issued",
          details: { targetEmpPkHash: pkHash, displayName, autoApprove,
                     expiresInSeconds: res.expiresInSeconds } }).catch(() => {});
        const minutes = Math.ceil(res.expiresInSeconds / 60);
        const lines = [
          (i18n_t("app.admin.code_issued_header") || "📲 機種追加コードを発行しました"),
          "",
          (i18n_t("app.admin.code_label") || "コード") + ":  " + res.code,
          (i18n_t("app.admin.code_for") || "対象") + ":  " + displayName,
          (i18n_t("app.admin.code_ttl") || "有効期限") + ":  " + minutes + (i18n_t("app.admin.code_min") || " 分"),
          (i18n_t("app.admin.code_mode") || "モード") + ":  " + (autoApprove ? (i18n_t("app.admin.code_auto_approve") || "自動承認") : (i18n_t("app.admin.code_manual_approve") || "承認必須")),
          "",
          (i18n_t("app.admin.code_instruction") || "このコードを社員の新端末で入力してもらってください。一回限り、TTL 後は失効します。"),
        ];
        window.prompt(lines.join("\n"), res.code);  // prompt にしておくとコピーしやすい
      } catch (e) {
        toast((i18n_t("app.admin.toast_code_failed") || "コード発行失敗: ") + (e?.message || e), "err", 8000);
      } finally {
        btn.disabled = false;
        btn.textContent = orig;
      }
    });
  });

  // Phase 7.1-S: "退社処理" ボタン handler — slot revoke + vault.employees 削除
  // #166-followup: 社員名 (slot ラベル) を社員一覧から直接変更する。
  listEl.querySelectorAll(".emp-rename-btn").forEach(btn => {
    btn.addEventListener("click", async () => {
      const slotId = btn.dataset.slotId;
      if (!slotId) return;
      const cur = btn.dataset.current || "";
      const next = prompt(i18n_t("app.corp.prompt_label") || "社員名 (空欄で削除):", cur);
      if (next === null) return;
      try {
        // 即時保存 (debounce キューは通さない)。 saveVault は必ず新 Arweave TX を書く。
        //   TX バッジは saveVault の呼び出し側が更新する設計なので、 ここで明示更新する
        //   (= 通常編集と同じく「保存中」→「保存済み (新 txid)」を表示)。
        updateSaveStatusBadge("saving");
        await _setSlotLabel(slotId, next.trim() || null);
        updateSaveStatusBadge("saved", { txid: currentLatestTxId() });
        toast(i18n_t("app.corp.toast_label_saved") || "✅ 名前を保存しました", "ok", 4000);
        await renderAdminConsole();
      } catch (e) {
        updateSaveStatusBadge("error", { error: e });
        toast((e?.message || String(e)), "err", 5000);
      }
    });
  });
  listEl.querySelectorAll(".emp-offboard-btn").forEach(btn => {
    btn.addEventListener("click", async () => {
      const slotId = btn.dataset.slotId;
      const pkHash = btn.dataset.pkHash;
      const displayName = btn.dataset.displayName || "(社員)";
      if (!slotId || !pkHash) return;

      const confirmMsg = i18n_t("app.admin.confirm_offboard", { name: displayName });

      if (!confirm(confirmMsg)) return;
      // 退社処理は社員一覧の変更をその場で書き込む (書き込み待ちの変更も入る) ので、待ちがあれば先に確かめる
      if (!(await confirmWriteWithPending("app.write_confirm.what_offboard"))) return;
      btn.disabled = true;
      btn.textContent = i18n_t("app.admin.btn_offboarding") || "退社処理中…";

      try {
        await corpSlotRevokeUI(slotId);
        _markOffboarded(pkHash);  // KV 伝播遅延中の pending 誤判定を防ぐ
        removeEmployeeUI(pkHash);
        scheduleSave(currentVault());
        await flushSaveDebounce().catch(() => {});
        toast(
          (i18n_t("app.admin.toast_offboarded") || "✅ {name} さんの退社処理が完了しました").replace("{name}", displayName),
          "ok", 6000
        );
        // Phase 7.2-E.4a: audit (退社処理)
        _auditPushEvent({ action: "employee-offboarded",
          details: { slotId, empPkHash: pkHash, displayName } }).catch(() => {});
        renderAdminConsole().catch(() => {});
      } catch (e) {
        toast(
          (i18n_t("app.admin.toast_offboard_failed") || "退社処理失敗: ") + (e?.message || String(e)),
          "err", 6000
        );
        btn.disabled = false;
        btn.textContent = i18n_t("app.admin.btn_offboard") || "🔴 退社処理";
      }
    });
  });

  // Phase 7.1-Q: "取り消して再招待" ボタン handler を全 row に bind
  listEl.querySelectorAll(".emp-revoke-btn").forEach(btn => {
    btn.addEventListener("click", async () => {
      const slotId = btn.dataset.slotId;
      if (!slotId) return;
      const ok = confirm(
        i18n_t("app.admin.confirm_revoke_reinvite") ||
        "この社員の登録を取り消して、新しい招待コードを発行します。\n" +
        "もう一度この社員に招待 URL を送って signup し直してもらうと、\n" +
        "Recovery が改めて admin に届きます。続行しますか？"
      );
      if (!ok) return;
      btn.disabled = true;
      btn.textContent = i18n_t("app.admin.btn_revoking") || "取消中…";
      try {
        const r = await corpSlotRevokeUI(slotId);
        toast(
          (i18n_t("app.admin.toast_revoked_with_code") ||
           "✅ 招待を再発行しました。新コード: ") + (r?.code || "(発行済)"),
          "ok", 10000
        );
        // Phase 7.2-E.4a: audit (slot revoke + 再招待)
        _auditPushEvent({ action: "slot-revoked-reinvited",
          details: { slotId, newCodeIssued: !!r?.code } }).catch(() => {});
        // re-render
        renderAdminConsole().catch(() => {});
      } catch (e) {
        toast((i18n_t("app.admin.toast_revoke_failed") || "取消失敗: ") + (e?.message || String(e)), "err", 6000);
        btn.disabled = false;
        btn.textContent = i18n_t("app.admin.btn_revoke_reinvite") || "🔄 取り消して再招待";
      }
    });
  });
}

/**
 * Phase 7.1-G.2: Admin が relay inbox から「recovery-deposit (社員 signup 直後)」を
 * 取得・処理する。
 *
 * Each pending deposit について:
 *   1. ECIES 復号 (admin の signing private key で)
 *   2. JSON payload (= { recovery, displayName, ... }) を取り出す
 *   3. addEmployeeUI で vault.employees に追加 (encryptRecoveryWithMek 経由で再暗号化)
 *   4. corpRelayAckUI で server から relay 削除
 *   5. scheduleSave で vault 変更を flush
 */
async function _processRecoveryDeposits() {
  let inbox;
  try {
    const r = await corpRelayInboxUI();
    inbox = r?.items || [];
  } catch (e) {
    console.warn("[admin] relay inbox fetch failed:", e?.message ?? e);
    return;
  }
  const deposits = inbox.filter(it => it.kind === "recovery-deposit");
  if (deposits.length === 0) return;

  // admin の signing private key (= ECIES decrypt 用 raw scalar)
  const adminPrivKeyRaw = await currentSigningPrivateKeyRaw();
  if (!adminPrivKeyRaw) {
    console.warn("[admin] cannot get private key — skipping recovery-deposit processing");
    return;
  }

  let processedCount = 0;
  for (const dep of deposits) {
    try {
      // 1. Decode the wrapped payload (= b64u of JSON of ECIES envelope)
      const wrappedBytes = b64uDecode(dep.payload);
      const wrappedJson = new TextDecoder().decode(wrappedBytes);
      const wrapped = JSON.parse(wrappedJson);
      const eciesPayload = {
        ephemeralPublicKey: b64uDecode(wrapped.ephemeralPublicKey),
        iv:                 b64uDecode(wrapped.iv),
        ciphertext:         b64uDecode(wrapped.ciphertext),
      };
      // 2. ECIES decrypt
      const plaintextBytes = await eciesDecrypt(adminPrivKeyRaw, eciesPayload);
      const plaintext = new TextDecoder().decode(plaintextBytes);
      const meta = JSON.parse(plaintext);
      if (!meta?.recovery) throw new Error("decrypted payload missing recovery");
      // 3. Add to vault.employees[] (encryptRecoveryWithMek で admin の MEK で再暗号化)
      await addEmployeeUI({
        userId: dep.from,  // 社員の publicKeyHash を userId として使う
        displayName: meta.displayName || dep.from.slice(0, 12),
        publicKeyHash: dep.from,
        recovery: meta.recovery,
      });
      // 4. Ack to server (= delete the relay entry)
      try { await corpRelayAckUI(dep.id); } catch (e) { console.warn("[admin] ack failed (non-fatal):", e?.message); }
      processedCount++;
    } catch (e) {
      console.error("[admin] failed to process deposit:", dep.id, e?.message);
    }
  }

  if (processedCount > 0) {
    toast((i18n_t("app.admin.toast.recovery_deposits_processed") || "🆕 新社員 Recovery を ") + processedCount + (i18n_t("app.admin.toast.recovery_deposits_processed_unit") || " 件処理しました"), "ok", 6000);
    // session.vault を変更したので Arweave に flush する必要あり
    scheduleSave(currentVault());
    // Phase 7.1-AH: corp/info を再 fetch してから _renderAdminEmployeesList を呼ぶ。
    // 旧版は state._corpInfo を流用していたが、それだと server-side slot が古いまま
    // 'orphan/離脱済' 誤判定が起きていた (Yamaki 報告)。
    try {
      const freshInfo = await corpInfoUI();
      state._corpInfo = freshInfo;
      _renderAdminEmployeesList(currentVault()?.employees || [], freshInfo);
    } catch (e) {
      console.warn("[admin] corpInfoUI refresh after deposit failed (fallback to cached):", e?.message);
      _renderAdminEmployeesList(currentVault()?.employees || [], state._corpInfo || null);
    }
  }
}

async function _refreshAdminInbox() {
  const listEl = document.getElementById("admin-inbox-list");
  const emptyEl = document.getElementById("admin-inbox-empty");
  if (!listEl) return;

  let items = [];
  try {
    const r = await corpAdminInboxUI();
    items = r?.items || [];
  } catch (e) {
    console.warn("[admin] inbox fetch failed:", e?.message ?? e);
    return;
  }

  // Clear all children except emptyEl
  Array.from(listEl.children).forEach(c => { if (c !== emptyEl) c.remove(); });

  if (items.length === 0) {
    if (emptyEl) emptyEl.classList.remove("hidden");
    return;
  }
  if (emptyEl) emptyEl.classList.add("hidden");

  for (const req of items) {
    const row = document.createElement("div");
    const isAutoApprove = req.autoApprove === true;
    row.style.cssText = "border:1px solid " + (isAutoApprove ? "#10B981" : "#F59E0B") +
                        "; border-radius:6px; padding:10px 12px; background:" +
                        (isAutoApprove ? "#ECFDF5" : "#FFFBEB") + ";";
    const kindLabel = ({
      "device-add": "📲 機種追加",
      "password-change": "🔑 マスターパスワード変更",
      "deep-recovery": "🆘 全機種紛失復旧",
    })[req.kind] || req.kind;
    const autoBadge = isAutoApprove
      ? `<span style="background:#10B981; color:#fff; padding:1px 6px; border-radius:3px; font-size:10px; margin-left:6px;">自動承認</span>`
      : "";
    row.innerHTML = `
      <p style="margin:0 0 6px; font-size:13px;">
        <strong>${kindLabel}</strong>${autoBadge} from
        <code style="font-size:11px;">${escapeHtml((req.employeePkHash || "").slice(0, 16))}…</code>
      </p>
      <p style="margin:0 0 8px; font-size:11px; opacity:0.6;">
        端末名: ${escapeHtml(req.displayName || "—")} ·
        作成: ${escapeHtml(req.createdAt || "")}` +
        (req.redeemedFromIp ? ` · IP: <code>${escapeHtml(req.redeemedFromIp)}</code>` : "") +
      `
      </p>
      <div style="display:flex; gap:6px;">
        <button class="btn-primary admin-approve-btn" data-req-id="${escapeHtml(req.reqId)}"
                data-emp-pkhash="${escapeHtml(req.employeePkHash)}"
                data-new-device-pubkey="${escapeHtml(req.newDevicePubKey)}"
                style="font-size:12px;">${isAutoApprove ? "⚡ 自動承認実行" : "✅ 承認"}</button>
        <button class="btn-outline admin-deny-btn" data-req-id="${escapeHtml(req.reqId)}"
                style="font-size:12px;">❌ 拒否</button>
      </div>
    `;
    listEl.appendChild(row);
  }

  // Phase 7.1-AC: autoApprove フラグ付の項目は admin が来た瞬間に自動承認実行
  // (= admin がアプリを開いてさえいれば admin の操作なしに Recovery が relay 配信される)
  const autoItems = items.filter(it => it.autoApprove === true);
  if (autoItems.length > 0) {
    for (const req of autoItems) {
      try {
        // 仮想 button オブジェクトで _adminApprove を再利用
        const fakeBtn = {
          dataset: {
            reqId: req.reqId,
            empPkhash: req.employeePkHash,
            newDevicePubkey: req.newDevicePubKey,
          },
          disabled: false,
          textContent: "",
        };
        await _adminApprove(fakeBtn);
      } catch (e) {
        console.warn("[admin] auto-approve failed for", req.reqId, e?.message ?? e);
      }
    }
  }
}

// Admin: invite link 生成
document.getElementById("admin-invite-btn")?.addEventListener("click", async () => {
  const btn = document.getElementById("admin-invite-btn");
  const errEl = document.getElementById("admin-invite-error");
  const resultEl = document.getElementById("admin-invite-result");
  const urlEl = document.getElementById("admin-invite-url");
  errEl?.classList.add("hidden");
  resultEl?.classList.add("hidden");
  btn.disabled = true;
  const label = btn.textContent;
  btn.textContent = "生成中…";
  try {
    // #166: 招待時に入力された社員名を slot ラベルとして保存する。
    //   旧実装はこの入力 (admin-invite-display) を読まず捨てていた。
    const nameEl = document.getElementById("admin-invite-display");
    const empName = (nameEl?.value || "").trim().slice(0, 60);
    const r = await corpSlotCreateUI();
    if (!r?.code) throw new Error("no code returned");
    // slot ラベル (= 社員名) を admin vault に保存。 失敗しても招待コード自体は有効。
    if (empName && r.slotId) {
      try { await _setSlotLabel(r.slotId, empName); }
      catch (le) { console.warn("[invite] slot label save failed:", le?.message); }
    }
    // Phase 7.1-AE.2: URL ではなく code のみを表示 (phishing 防止)
    if (urlEl) urlEl.value = r.code;
    if (nameEl) nameEl.value = "";
    resultEl?.classList.remove("hidden");
  } catch (e) {
    if (errEl) {
      errEl.textContent = (i18n_t("app.admin.invite_error_prefix") || "招待コード生成エラー: ") + (e?.message ?? e);
      errEl.classList.remove("hidden");
    }
  } finally {
    btn.disabled = false;
    btn.textContent = label;
  }
});

// Admin: inbox 再読み込み
document.getElementById("admin-inbox-refresh")?.addEventListener("click", () => {
  _refreshAdminInbox().catch(() => {});
});

// Admin: approve / deny via event delegation
document.getElementById("admin-inbox-list")?.addEventListener("click", async (ev) => {
  const approveBtn = ev.target.closest(".admin-approve-btn");
  const denyBtn    = ev.target.closest(".admin-deny-btn");
  if (approveBtn) {
    await _adminApprove(approveBtn);
  } else if (denyBtn) {
    await _adminDeny(denyBtn);
  }
});

async function _adminApprove(btn) {
  const reqId = btn.dataset.reqId;
  const empPkHash = btn.dataset.empPkhash;
  const newDevicePubKeyB64 = btn.dataset.newDevicePubkey;
  if (!reqId || !empPkHash || !newDevicePubKeyB64) return;

  btn.disabled = true;
  const label = btn.textContent;
  btn.textContent = "承認中…";
  try {
    // 1. Decrypt employee's Recovery from admin's vault (= MEK decrypt 内部で処理)
    const recovery = await decryptEmployeeRecoveryUI(empPkHash);
    if (!recovery) throw new Error("この社員の Recovery が admin の vault に見つかりません");
    // 2. ECIES encrypt with the new device's public key
    const newDevicePubKey = b64uDecode(newDevicePubKeyB64);
    const enc = new TextEncoder();
    const payload = await eciesEncrypt(newDevicePubKey, enc.encode(recovery));
    // 3. Serialize ECIES payload to b64url JSON
    const payloadJson = JSON.stringify({
      ephemeralPublicKey: b64uEncode(payload.ephemeralPublicKey),
      iv:                 b64uEncode(payload.iv),
      ciphertext:         b64uEncode(payload.ciphertext),
    });
    const payloadB64 = b64uEncode(new TextEncoder().encode(payloadJson));
    // 4. Send to server (= relay creation)
    await corpAdminApproveUI({ reqId, payload: payloadB64 });
    // Phase 7.2-E.4a: audit (device-add 承認)
    _auditPushEvent({ action: "device-add-approved",
      details: { reqId, empPkHash } }).catch(() => {});
    toast(i18n_t("app.admin.toast.approved") || "✅ 承認しました。社員側で受信されます (24h 以内)。", "ok", 6000);
    await _refreshAdminInbox();
  } catch (e) {
    toast((i18n_t("app.admin.toast.approve_failed") || "❌ 承認失敗: ") + (e?.message ?? e), "error", 8000);
    btn.disabled = false;
    btn.textContent = label;
  }
}

async function _adminDeny(btn) {
  const reqId = btn.dataset.reqId;
  if (!reqId) return;
  const reason = window.prompt(i18n_t("app.admin.prompt.deny_reason") || "拒否理由 (任意、空でも OK):", "") || "";
  btn.disabled = true;
  const label = btn.textContent;
  btn.textContent = "拒否中…";
  try {
    await corpAdminDenyUI({ reqId, reason });
    // Phase 7.2-E.4a: audit (device-add 拒否)
    _auditPushEvent({ action: "device-add-denied",
      details: { reqId, reasonProvided: !!reason } }).catch(() => {});
    toast(i18n_t("app.admin.toast.denied") || "拒否しました", "ok", 5000);
    await _refreshAdminInbox();
  } catch (e) {
    toast((i18n_t("app.admin.toast.deny_failed") || "❌ 拒否失敗: ") + (e?.message ?? e), "error", 8000);
    btn.disabled = false;
    btn.textContent = label;
  }
}




// Phase 7.2-E: Audit event を ECIES(adminPubKey) で wrap + server に push (best effort)
async function _auditPushEvent(eventObj) {
  try {
    const { eciesEncrypt } = await import("/lib/vault-crypto.js?v=0972c87e");
    const info = state._corpInfo;
    const adminPubKeyB64u = info?.admin?.adminPublicKey || info?.member?.adminPublicKey;
    if (!adminPubKeyB64u) {
      // admin の pubkey が分からなければ push しない (= silent skip)
      console.warn("[audit] adminPublicKey not available, skip event push");
      return;
    }
    const pubRaw = b64uDecode(adminPubKeyB64u);
    if (pubRaw.length !== 65 || pubRaw[0] !== 0x04) {
      console.warn("[audit] invalid adminPublicKey format");
      return;
    }
    const fullEvent = {
      ...eventObj,
      at: new Date().toISOString(),
      // actor は server 側で signed request の pkHash から自動 set される (= fromPkHash field)
    };
    const enc = new TextEncoder();
    const payload = await eciesEncrypt(pubRaw, enc.encode(JSON.stringify(fullEvent)));
    const wrapped = JSON.stringify({
      ephemeralPublicKey: b64uEncode(payload.ephemeralPublicKey),
      iv:                 b64uEncode(payload.iv),
      ciphertext:         b64uEncode(payload.ciphertext),
    });
    const payloadB64 = b64uEncode(new TextEncoder().encode(wrapped));
    await corpAuditPushUI(payloadB64);
  } catch (e) {
    // 監査ログ送信は best effort、 失敗してもメイン操作には影響させない
    console.warn("[audit] push failed (non-fatal):", e?.message);
  }
}

// Phase 7.2-A: Admin: Network policy (IP allowlist) save handler
document.getElementById("admin-netpolicy-save-btn")?.addEventListener("click", async () => {
  const inputEl = document.getElementById("admin-ip-allowlist-input");
  const resultEl = document.getElementById("admin-netpolicy-result");
  const errEl = document.getElementById("admin-netpolicy-error");
  const btn = document.getElementById("admin-netpolicy-save-btn");
  resultEl?.classList.add("hidden");
  errEl?.classList.add("hidden");

  // Parse textarea: 1 行 1 CIDR、 # 以降コメント、 空行スキップ
  const lines = (inputEl?.value || "")
    .split(/\r?\n/)
    .map(l => l.trim())
    .filter(l => l.length > 0 && !l.startsWith("#"));

  // Phase 7.2-D: block-personal toggle 取得
  const blockPersonalEl = document.getElementById("admin-netpolicy-block-personal");
  const blockPersonal = !!blockPersonalEl?.checked;
  // Phase 7.2-F: restrict-read toggle 取得 (= 「読み出しも社内のみ」)
  const restrictReadEl = document.getElementById("admin-netpolicy-restrict-read");
  const restrictRead = !!restrictReadEl?.checked;

  btn.disabled = true;
  const orig = btn.textContent;
  btn.textContent = i18n_t("app.admin.netpolicy_saving") || "保存中…";
  try {
    const res = await corpAdminSetIpPolicyUI({
      ipAllowlist: lines,
      blockPersonalFromOurNetwork: blockPersonal,
      restrictReadToAllowlist: restrictRead,
    });
    // Phase 7.2 hotfix: 保存成功後に state._corpInfo を更新 (= 即座に reload しても残る)
    if (res?.company && state._corpInfo?.admin) {
      state._corpInfo.admin.ipAllowlist = res.company.ipAllowlist || [];
      state._corpInfo.admin.blockPersonalFromOurNetwork = res.company.blockPersonalFromOurNetwork === true;
      state._corpInfo.admin.restrictReadToAllowlist = res.company.restrictReadToAllowlist === true;
    }
    // Phase 7.2-E: audit event を push (= 非同期、 失敗しても save 成功は変わらない)
    _auditPushEvent({
      action: "set-ip-policy",
      details: {
        ipAllowlistCount: lines.length,
        blockPersonalFromOurNetwork: blockPersonal,
        restrictReadToAllowlist: restrictRead,
      },
    }).catch(() => {});
    if (resultEl) {
      const count = (res?.company?.ipAllowlist || []).length;
      resultEl.textContent = (i18n_t("app.admin.netpolicy_save_ok") || "✅ 保存しました ({count} 件の CIDR)").replace("{count}", count);
      resultEl.classList.remove("hidden");
    }
  } catch (e) {
    if (errEl) {
      let msg;
      if (e.code === "invalid_cidr") {
        msg = (i18n_t("app.admin.netpolicy_invalid_cidr") || "不正な CIDR: ") + (e.offender || "");
      } else if (e.code === "too_many") {
        msg = i18n_t("app.admin.netpolicy_too_many") || "CIDR が多すぎます (上限 1024)";
      } else if (e.code === "admin_ip_not_in_allowlist") {
        // (legacy code、 7.2-D.2 修正前の whole-list check 用)
        msg = e.message || (i18n_t("app.admin.netpolicy_admin_not_in_list") ||
          "あなたの現在 IP が allowlist に含まれていません。 allowlist 内のいずれかの IP からアクセスして save してください (VPN 経由でも OK)。");
      } else if (e.code === "added_cidr_not_containing_admin") {
        msg = e.message || (i18n_t("app.admin.netpolicy_added_cidr_invalid") ||
          "新規追加した CIDR の中に admin の現在 IP を含まないものが含まれています。 admin がその CIDR 内に居る状態で save してください (VPN 経由でも OK)。");
      } else if (e.code === "admin_ip_unknown") {
        msg = i18n_t("app.admin.netpolicy_admin_ip_unknown") || "admin の現在 IP が判定できませんでした。 もう一度試してください。";
      } else {
        msg = (i18n_t("app.admin.netpolicy_save_failed") || "保存失敗: ") + (e?.message || e);
      }
      errEl.textContent = msg;
      errEl.classList.remove("hidden");
    }
  } finally {
    btn.disabled = false;
    btn.textContent = orig;
  }
});

// Phase 7.2-E: Admin: 監査ログ取得 + 復号 + 表示
let _adminAuditCache = [];

/**
 * Phase 7.2-E.5: 復号済 audit events を vault.auditLog[] に append (新規 id のみ)。
 * 最大 1000 件保持、 超過は古いものを drop。
 * @param {Array} decryptedEvents
 * @returns {number} append された新規 event 数
 */
function _persistAuditEventsImpl(decryptedEvents) {
  const v = currentVault();
  if (!v) return 0;
  if (!Array.isArray(v.auditLog)) v.auditLog = [];
  const existingIds = new Set(v.auditLog.map(e => e.id));
  let added = 0;
  for (const ev of decryptedEvents || []) {
    if (!ev?.id) continue;
    if (existingIds.has(ev.id)) continue;
    v.auditLog.push(ev);
    existingIds.add(ev.id);
    added++;
  }
  if (v.auditLog.length > 1000) {
    v.auditLog.sort((a, b) => (a.id < b.id ? 1 : -1));  // newest first
    v.auditLog = v.auditLog.slice(0, 1000);
  }
  if (added > 0) {
    // 保存は debounce 経由で遅延 (= 同期 saveVault は重い、 別 ack 操作と batch)
    try { scheduleSave?.(v); } catch (e) { /* non-fatal */ }
  }
  return added;
}
// ============================================================================
// Phase 7.2-B v2: 緊急復旧用 会社共通鍵 (K1) export
// ----------------------------------------------------------------------------
// v1 時代は "server keypair" (= envelope.ws を server が wrap する設計) を export して
// いたが、 v2 で ws/server keypair は完全廃止された。 v2 では各社員 vault が
// real_MEK = HKDF(K1 ‖ K2) で暗号化されており、 K1 は admin vault の k1Current /
// k1History に平文 (b64u) で存在する。 サービス終了後は server の unwrap-k1 が死ぬため、
// admin がこの K1 を export し、 各社員が arpass-emergency-restore.html で
// 自分の factors (2-of-3) と合わせて vault を復号する。
//
// セキュリティ: K1 単体ではどの vault も開けない。 K2 (= 各社員固有、 各人の
// Master/Passkey/Recovery 由来) が別途必要。 このファイルが流出しても攻撃者は
// 各社員の 2-of-3 factor を入手しない限り 1 件も復号できない。
// ============================================================================
document.getElementById("admin-emergency-export-btn")?.addEventListener("click", async () => {
  const btn = document.getElementById("admin-emergency-export-btn");
  const resultEl = document.getElementById("admin-emergency-export-result");
  const errorEl = document.getElementById("admin-emergency-export-error");
  resultEl?.classList.add("hidden");
  errorEl?.classList.add("hidden");

  if (!isAdminMode()) {
    if (errorEl) {
      errorEl.textContent = (i18n_t("app.admin.emergency_export_no_keys") ||
        "K1 を export できるのは admin mode のみです。 admin vault を unlock してから再試行してください。");
      errorEl.classList.remove("hidden");
    }
    return;
  }

  // K1 export payload を admin vault から構築 (= getAdminK1EmergencyExport が
  //   admin mode / K1 存在チェックを行い、 未生成なら throw する)。
  let k1Export;
  try {
    k1Export = getAdminK1EmergencyExport();
  } catch (e) {
    if (errorEl) {
      errorEl.textContent = (i18n_t("app.admin.emergency_export_no_keys") ||
        "K1 が admin vault にありません。 admin tab で「K1 を生成」を実行してから再試行してください。") +
        (e?.message ? ` (${e.message})` : "");
      errorEl.classList.remove("hidden");
    }
    return;
  }

  // 二重確認
  const confirmMsg = (i18n_t("app.admin.emergency_export_confirm") ||
    "🆘 緊急復旧用の export です。\n\n" +
    "本当に Arpass のサービスが利用できない状況ですか?\n" +
    "この JSON には会社共通鍵 K1 が含まれます。 各社員が自分の 2-of-3 factor と\n" +
    "合わせて使うことで、 server なしで vault を復号できます。\n\n" +
    "続行しますか? (= JSON ファイルをダウンロード)");
  if (!confirm(confirmMsg)) return;
  const confirmMsg2 = (i18n_t("app.admin.emergency_export_confirm2") ||
    "最終確認: この K1 ファイルは信頼できる経路 (物理手渡し / 暗号化 USB 等) でのみ\n" +
    "社員に配布してください。 続行しますか?");
  if (!confirm(confirmMsg2)) return;

  btn.disabled = true;
  try {
    const cid = k1Export.companyId || null;
    const exportPayload = {
      kind: "arpass-business-k1-emergency-export",
      version: 2,
      companyId: cid,
      generatedAt: new Date().toISOString(),
      generatedByAdminPkHash: readMeta()?.publicKeyHash || readMeta()?.credIdHash || null,
      warning: "This file contains the company-common key K1 for Business mode vaults. " +
               "K1 alone CANNOT decrypt any vault — each employee also needs 2 of their own " +
               "3 factors (Master password / Passkey / Recovery). Distribute only after the " +
               "Arpass service has permanently shut down, over a trusted channel. " +
               "Use with arpass-emergency-restore.html on each employee device.",
      // K1 material (b64u, 32 byte each)
      k1Version: k1Export.k1Version,                  // current K1 version
      k1Current: k1Export.k1Current,                  // b64u
      k1History: k1Export.k1History,                  // [{ version, k1 (b64u), retiredAt }]
    };

    const blob = new Blob([JSON.stringify(exportPayload, null, 2)], { type: "application/json" });
    // iOS 殻でも保存できるよう共通ヘルパー経由 (共有シート / download を自動振分)
    arpassSaveBlob(blob, `arpass-business-k1-${cid || "company"}-${Date.now()}.json`);

    // audit push
    _auditPushEvent({
      action: "emergency-k1-export",
      details: {
        companyId: cid,
        k1Version: k1Export.k1Version,
        historyCount: Array.isArray(k1Export.k1History) ? k1Export.k1History.length : 0,
        atShutdown: true,
      },
    }).catch(() => {});

    if (resultEl) {
      resultEl.innerHTML =
        "✅ 会社共通鍵 (K1) の JSON file をダウンロードしました。<br>" +
        "<strong>取扱注意:</strong> このファイルには会社共通鍵 K1 が含まれます。 " +
        "K1 単体では vault は開けません (= 各社員の 2-of-3 factor が別途必要) が、 " +
        "信頼できる経路 (= 物理的手渡し / 暗号化 USB 等) でのみ社員に配布してください。<br>" +
        "社員は <code>arpass-emergency-restore.html</code> でこの JSON と自分のマスターパスワード / Recovery を入力し、 " +
        "server なしで vault を復号できます。";
      resultEl.classList.remove("hidden");
    }
    toast(i18n_t("app.admin.emergency_export_toast_ok") || "✅ K1 緊急 export 完了", "ok", 8000);
  } catch (e) {
    console.error("[emergency-export] failed:", e);
    if (errorEl) {
      errorEl.textContent = (i18n_t("app.admin.emergency_export_failed_prefix") || "Export 失敗: ") + (e?.message || String(e));
      errorEl.classList.remove("hidden");
    }
  } finally {
    btn.disabled = false;
  }
});

// ============================================================================
// Phase 7.2-B v2: 旧 KEK rotation handler は廃止
// ----------------------------------------------------------------------------
// v1 の "server keypair" rotation (= /api/corp/admin/upload-keypair +
// /api/corp/admin/rotate-kek を叩き、 privateKeyJwk を vault.serverPrivateKeys に
// escrow する設計) は v2 で完全に撤廃された。 v2 では company privkey / server
// keypair の server-side 永続保管は存在せず、 鍵 rotation は会社共通鍵 K1 の
// rotation (= admin K1 セクションの rotateOrCreateAdminK1) に一本化されている。
//
// vault.serverPrivateKeys は v1 のデッドフィールド。 ここでは一切書き込まない。
// 旧ボタン (#admin-kek-rotate-btn) が DOM に残っていても、 誤操作で v1 API を
// 叩かないよう no-op の説明ハンドラに置き換える。
// ============================================================================
document.getElementById("admin-kek-rotate-btn")?.addEventListener("click", () => {
  const resultEl = document.getElementById("admin-kek-rotate-result");
  const errorEl = document.getElementById("admin-kek-rotate-error");
  resultEl?.classList.add("hidden");
  if (errorEl) {
    errorEl.textContent = (i18n_t("app.admin.kek_rotate_deprecated") ||
      "この機能は廃止されました。 鍵の rotation は「会社共通鍵 (K1)」セクションの " +
      "「K1 を rotate」から実行してください。");
    errorEl.classList.remove("hidden");
  }
});

document.getElementById("admin-audit-refresh-btn")?.addEventListener("click", async () => {
  const listEl = document.getElementById("admin-audit-list");
  const emptyEl = document.getElementById("admin-audit-empty");
  const errEl = document.getElementById("admin-audit-error");
  const ackBtn = document.getElementById("admin-audit-ack-btn");
  errEl?.classList.add("hidden");
  if (listEl) {
    Array.from(listEl.children).forEach(c => { if (c !== emptyEl) c.remove(); });
  }
  try {
    const r = await corpAuditPullUI();
    const items = r?.items || [];
    if (items.length === 0) {
      if (emptyEl) {
        emptyEl.textContent = i18n_t("app.admin.audit_empty_pulled") || "(監査ログは現在ありません)";
        emptyEl.classList.remove("hidden");
      }
      if (ackBtn) ackBtn.disabled = true;
      _adminAuditCache = [];
      return;
    }
    if (emptyEl) emptyEl.classList.add("hidden");

    // ECIES 復号: admin の signing 秘密鍵 (= ECDH 用 raw scalar) が必要
    const { currentSigningPrivateKeyRaw } = await import("/lib/vault-client.js?v=3b341042");
    const adminPrivKeyRaw = await currentSigningPrivateKeyRaw();
    if (!adminPrivKeyRaw) throw new Error("admin private key not available");

    const { eciesDecrypt } = await import("/lib/vault-crypto.js?v=0972c87e");
    const decryptedEvents = [];
    for (const item of items) {
      try {
        const wrappedBytes = b64uDecode(item.encrypted);
        const wrapped = JSON.parse(new TextDecoder().decode(wrappedBytes));
        const payload = {
          ephemeralPublicKey: b64uDecode(wrapped.ephemeralPublicKey),
          iv:                 b64uDecode(wrapped.iv),
          ciphertext:         b64uDecode(wrapped.ciphertext),
        };
        const ptBytes = await eciesDecrypt(adminPrivKeyRaw, payload);
        const event = JSON.parse(new TextDecoder().decode(ptBytes));
        decryptedEvents.push({ id: item.id, fromPkHash: item.fromPkHash, serverCreatedAt: item.createdAt, event });
      } catch (e) {
        decryptedEvents.push({ id: item.id, fromPkHash: item.fromPkHash, serverCreatedAt: item.createdAt, decryptError: e?.message || String(e) });
      }
    }
    _adminAuditCache = decryptedEvents;
    // Phase 7.2-E.5: vault に永続化 (新規 id だけ append)
    const persistAdded = _persistAuditEventsImpl(decryptedEvents);

    // 表示: vault.auditLog (= 永続) を newest-first で render
    // (= 直近 pull + 過去 ack 済 を合わせた完全な履歴)
    const vaultEntries = (currentVault()?.auditLog || []).slice();
    vaultEntries.sort((a, b) => (a.id < b.id ? 1 : -1));
    const displayList = vaultEntries.length > 0 ? vaultEntries : decryptedEvents;

    for (const e of displayList) {
      const row = document.createElement("div");
      row.style.cssText = "border: 1px solid var(--line); border-radius: 6px; padding: 8px 10px; font-size: 12px; line-height: 1.5;";
      row.classList.add("audit-row");
      row.dataset.action = e.event?.action || "";
      row.dataset.actor = e.fromPkHash || "";
      row.dataset.timestamp = e.event?.at || e.serverCreatedAt || "";
      const t = e.event?.at || e.serverCreatedAt;
      const action = e.event?.action || (e.decryptError ? `[decrypt error: ${e.decryptError}]` : "(unknown)");
      const detail = e.event?.details ? `<code style="font-size: 11px; opacity: 0.7;">${escapeHtml(JSON.stringify(e.event.details))}</code>` : "";
      const actor = e.fromPkHash ? `<code style="font-size: 11px; opacity: 0.6;">${escapeHtml(e.fromPkHash.slice(0, 12))}…</code>` : "";
      row.innerHTML =
        `<div style="display: flex; gap: 10px; align-items: baseline;">` +
        `<strong>${escapeHtml(action)}</strong>` +
        `<span style="font-size: 11px; opacity: 0.7;">${escapeHtml(t || "")}</span>` +
        `${actor}` +
        `</div>` +
        (detail ? `<div style="margin-top: 4px;">${detail}</div>` : "");
      listEl?.appendChild(row);
    }
    if (ackBtn) {
      ackBtn.disabled = false;
      ackBtn.textContent = (i18n_t("app.admin.audit_ack_btn_n") || "✅ 全て確認済 (= server から削除) [{n} 件]").replace("{n}", decryptedEvents.length);
    }
  } catch (e) {
    if (errEl) {
      errEl.textContent = (i18n_t("app.admin.audit_failed") || "監査ログ取得失敗: ") + (e?.message || e);
      errEl.classList.remove("hidden");
    }
  }
});

// Phase 7.2-E.6: filter + export
function _adminAuditApplyFilter() {
  const fAction = (document.getElementById("admin-audit-filter-action")?.value || "").trim().toLowerCase();
  const fActor  = (document.getElementById("admin-audit-filter-actor")?.value || "").trim().toLowerCase();
  const fFrom   = document.getElementById("admin-audit-filter-from")?.value || "";
  const fTo     = document.getElementById("admin-audit-filter-to")?.value || "";
  const rows = document.querySelectorAll(".audit-row");
  let shownCount = 0;
  for (const row of rows) {
    let visible = true;
    const action = (row.dataset.action || "").toLowerCase();
    const actor  = (row.dataset.actor || "").toLowerCase();
    const ts     = row.dataset.timestamp || "";
    if (fAction && !action.includes(fAction)) visible = false;
    if (fActor && !actor.startsWith(fActor)) visible = false;
    if (fFrom && ts && ts < fFrom) visible = false;
    if (fTo && ts && ts > fTo + "T23:59:59Z") visible = false;
    row.style.display = visible ? "" : "none";
    if (visible) shownCount++;
  }
  return shownCount;
}
["admin-audit-filter-action", "admin-audit-filter-actor", "admin-audit-filter-from", "admin-audit-filter-to"].forEach(id => {
  document.getElementById(id)?.addEventListener("input", _adminAuditApplyFilter);
  document.getElementById(id)?.addEventListener("change", _adminAuditApplyFilter);
});
document.getElementById("admin-audit-filter-clear-btn")?.addEventListener("click", () => {
  for (const id of ["admin-audit-filter-action", "admin-audit-filter-actor", "admin-audit-filter-from", "admin-audit-filter-to"]) {
    const el = document.getElementById(id);
    if (el) el.value = "";
  }
  _adminAuditApplyFilter();
});

// Phase 7.2-E.6: JSON / CSV export
function _adminAuditGetEntries() {
  return (currentVault()?.auditLog || _adminAuditCache || []).slice();
}
function _downloadFile(filename, content, mime) {
  const blob = new Blob([content], { type: mime });
  // iOS 殻でも保存できるよう共通ヘルパー経由 (共有シート / download を自動振分)
  arpassSaveBlob(blob, filename);
}
document.getElementById("admin-audit-export-json-btn")?.addEventListener("click", () => {
  const entries = _adminAuditGetEntries();
  if (entries.length === 0) {
    toast(i18n_t("app.admin.audit_export_empty") || "エクスポートする監査ログがありません", "warn", 4000);
    return;
  }
  const data = JSON.stringify({
    exportedAt: new Date().toISOString(),
    companyId: state.vault?.companyId,
    count: entries.length,
    events: entries,
  }, null, 2);
  const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
  _downloadFile(`arpass-audit-${stamp}.json`, data, "application/json");
});
document.getElementById("admin-audit-export-csv-btn")?.addEventListener("click", () => {
  const entries = _adminAuditGetEntries();
  if (entries.length === 0) {
    toast(i18n_t("app.admin.audit_export_empty") || "エクスポートする監査ログがありません", "warn", 4000);
    return;
  }
  // CSV columns: id, timestamp, action, fromPkHash, details(JSON), serverCreatedAt
  const escape = (s) => {
    if (s == null) return "";
    const str = String(s);
    if (/[",\n\r]/.test(str)) return `"${str.replace(/"/g, '""')}"`;
    return str;
  };
  const lines = ["id,timestamp,action,fromPkHash,details,serverCreatedAt"];
  for (const e of entries) {
    lines.push([
      escape(e.id),
      escape(e.event?.at || e.serverCreatedAt),
      escape(e.event?.action || (e.decryptError ? `[decrypt error]` : "")),
      escape(e.fromPkHash),
      escape(e.event?.details ? JSON.stringify(e.event.details) : ""),
      escape(e.serverCreatedAt),
    ].join(","));
  }
  const stamp = new Date().toISOString().replace(/[:.]/g, "-").slice(0, 19);
  _downloadFile(`arpass-audit-${stamp}.csv`, "\uFEFF" + lines.join("\n"), "text/csv;charset=utf-8");
});

document.getElementById("admin-audit-ack-btn")?.addEventListener("click", async () => {
  const errEl = document.getElementById("admin-audit-error");
  errEl?.classList.add("hidden");
  if (_adminAuditCache.length === 0) return;
  if (!confirm(i18n_t("app.admin.audit_ack_confirm") ||
    "監査ログを server から削除します。 取得しなおせなくなる前に、 必要なら自分で記録してください。 続行しますか?")) return;
  try {
    const ids = _adminAuditCache.map(e => e.id);
    await corpAuditAckUI(ids);
    _adminAuditCache = [];
    // Re-render empty
    const listEl = document.getElementById("admin-audit-list");
    const emptyEl = document.getElementById("admin-audit-empty");
    const ackBtn = document.getElementById("admin-audit-ack-btn");
    if (listEl) {
      Array.from(listEl.children).forEach(c => { if (c !== emptyEl) c.remove(); });
    }
    if (emptyEl) {
      emptyEl.textContent = i18n_t("app.admin.audit_acked") || "(全て削除しました)";
      emptyEl.classList.remove("hidden");
    }
    if (ackBtn) {
      ackBtn.disabled = true;
      ackBtn.textContent = i18n_t("app.admin.audit_ack_btn") || "✅ 全て確認済 (= server から削除)";
    }
  } catch (e) {
    if (errEl) {
      errEl.textContent = (i18n_t("app.admin.audit_ack_failed") || "削除失敗: ") + (e?.message || e);
      errEl.classList.remove("hidden");
    }
  }
});

// Phase 7.2-A: Admin: 現在の IP を確認 (= /api/whoami)
document.getElementById("admin-netpolicy-whoami-btn")?.addEventListener("click", async () => {
  const resultEl = document.getElementById("admin-netpolicy-whoami-result");
  if (resultEl) {
    resultEl.classList.remove("hidden");
    resultEl.textContent = i18n_t("app.admin.netpolicy_whoami_loading") || "取得中…";
  }
  try {
    const r = await fetch("/api/whoami", { method: "GET", headers: { "Cache-Control": "no-store" } });
    const j = await r.json();
    if (!j.ok || !j.ip) throw new Error("no IP returned");
    if (resultEl) {
      // Phase 7.2-A UX fix: IPv6 は Privacy Extensions で下位 64 bit が定期的に変動するため、
      //   /128 (端末 1 つだけ) を suggest すると数日で動かなくなる。 /64 を suggest 推奨。
      const ipv4Comment = i18n_t("app.admin.netpolicy_whoami_cidr_comment_ipv4") || "# この端末 1 つだけ";
      const ipv6Comment = i18n_t("app.admin.netpolicy_whoami_cidr_comment_ipv6") || "# このネットワーク全体 (= 推奨)";
      const cidrSuggestion = j.kind === "ipv6"
        ? `${j.ip}/64  ${ipv6Comment}`
        : `${j.ip}/32  ${ipv4Comment}`;
      resultEl.innerHTML =
        `🔍 <strong>${i18n_t("app.admin.netpolicy_whoami_label_yourip") || "あなたの現在の IP"}</strong> (${j.kind || "?"}):<br>` +
        `<code style="font-size: 14px;">${j.ip}</code><br>` +
        `<br>` +
        `<strong>${i18n_t("app.admin.netpolicy_whoami_label_suggest") || "allowlist に追加するなら"}:</strong><br>` +
        `<code>${cidrSuggestion}</code><br>` +
        `${j.cfIpCountry ? `<small>(${i18n_t("app.admin.netpolicy_whoami_label_country") || "country"}: ${j.cfIpCountry})</small><br>` : ""}` +
        `<br>` +
        `<small style="opacity: 0.7;">${i18n_t("app.admin.netpolicy_whoami_note") || "💡 社員も自分の IP を確認したい時は、 admin に伝えるか arpass.io/api/whoami を直接ブラウザで開いてください。"}</small>`;
    }
  } catch (e) {
    if (resultEl) {
      resultEl.textContent = (i18n_t("app.admin.netpolicy_whoami_failed") || "IP 取得失敗: ") + (e?.message || e);
    }
  }
});

// Phase 7.2-A: Admin: Network policy reset (= 制限なしに戻す)
document.getElementById("admin-netpolicy-reset-btn")?.addEventListener("click", async () => {
  const inputEl = document.getElementById("admin-ip-allowlist-input");
  const resultEl = document.getElementById("admin-netpolicy-result");
  const errEl = document.getElementById("admin-netpolicy-error");
  resultEl?.classList.add("hidden");
  errEl?.classList.add("hidden");

  if (!confirm(i18n_t("app.admin.netpolicy_reset_confirm") ||
    "IP allowlist を空にして 'ネットワーク制限なし' に戻します。 続行しますか?")) return;

  try {
    await corpAdminSetIpPolicyUI({ ipAllowlist: [], blockPersonalFromOurNetwork: false, restrictReadToAllowlist: false });
    if (inputEl) inputEl.value = "";
    const blockPersonalEl = document.getElementById("admin-netpolicy-block-personal");
    if (blockPersonalEl) blockPersonalEl.checked = false;
    const restrictReadEl = document.getElementById("admin-netpolicy-restrict-read");
    if (restrictReadEl) restrictReadEl.checked = false;
    if (resultEl) {
      resultEl.textContent = i18n_t("app.admin.netpolicy_reset_ok") || "✅ ネットワーク制限を解除しました";
      resultEl.classList.remove("hidden");
    }
  } catch (e) {
    if (errEl) {
      errEl.textContent = (i18n_t("app.admin.netpolicy_save_failed") || "保存失敗: ") + (e?.message || e);
      errEl.classList.remove("hidden");
    }
  }
});

// Phase 7.2-A: renderAdminConsole 時に現在の policy を input に反映
async function _renderAdminNetPolicy() {
  const inputEl = document.getElementById("admin-ip-allowlist-input");
  if (!inputEl) return;
  try {
    let info = state._corpInfo;
    // state._corpInfo が空なら直接 fetch (= 防御的に二重化、 renderAdminConsole で
    // 既に fetch + cache されているはずだが念のため)
    if (!info?.admin) {
      try {
        const { corpInfoUI } = await import("/lib/vault-client.js?v=3b341042");
        info = await corpInfoUI();
        state._corpInfo = info;
      } catch (e) {
        console.warn("[netpolicy] corpInfoUI failed:", e?.message);
      }
    }
    if (info?.admin?.ipAllowlist && info.admin.ipAllowlist.length > 0) {
      inputEl.value = info.admin.ipAllowlist.join("\n");
    } else {
      inputEl.value = "";  // 制限なし状態を反映
    }
    const blockPersonalEl = document.getElementById("admin-netpolicy-block-personal");
    if (blockPersonalEl) {
      blockPersonalEl.checked = info?.admin?.blockPersonalFromOurNetwork === true;
    }
    // Phase 7.2-F: restrict-read toggle 復元
    const restrictReadEl = document.getElementById("admin-netpolicy-restrict-read");
    if (restrictReadEl) {
      restrictReadEl.checked = info?.admin?.restrictReadToAllowlist === true;
    }
    // 素早い解錠 (社員): 会社の設定を反映 (未設定 = ON)
    const quAllowedEl = document.getElementById("admin-qu-allowed");
    if (quAllowedEl) quAllowedEl.checked = info?.admin?.quickUnlockAllowed !== false;
  } catch (e) {
    console.warn("[netpolicy] render failed:", e?.message);
  }
}

// records タブからも lock 押せる
// ---- Records list rendering ------------------------------------------
function renderRecordsList() {
  _renderRecordsListInner();
  _afterRecordsListRender();
}

function _renderRecordsListInner() {
  const listEl = document.getElementById("records-list");
  const emptyEl = document.getElementById("records-list-empty");
  if (!listEl) return;
  // Phase 7.0g: corrections override + tombstones 除外 (audit-correct view)
  const allRecords = state.vault ? getCurrentRecords(state.vault) : [];

  if (allRecords.length === 0) {
    emptyEl?.classList.remove("hidden");
    emptyEl.querySelector("h2")?.setAttribute("data-i18n", "app.records.empty_heading");
    listEl.innerHTML = "";
    updateRecordsFilterCount(0, 0);
    return;
  }

  // Phase 7.0f: filter 適用 (quick search + 詳細 filter の組合わせ AND)
  const filtered = applyRecordsFilter(allRecords);

  if (filtered.length === 0) {
    emptyEl?.classList.remove("hidden");
    // フィルタ結果 0 件のメッセージに切替 (i18n key を一時 swap)
    const h2 = emptyEl.querySelector("h2");
    const p = emptyEl.querySelector("p:not([style])");
    if (h2) { h2.textContent = i18n_t("app.records.empty_filtered_heading"); }
    if (p)  { p.textContent  = i18n_t("app.records.empty_filtered_text"); }
    listEl.innerHTML = "";
    updateRecordsFilterCount(0, allRecords.length);
    return;
  }
  emptyEl?.classList.add("hidden");
  updateRecordsFilterCount(filtered.length, allRecords.length);

  // 新しい順 (createdAt desc)
  const sorted = [...filtered].sort((a, b) => (b.createdAt ?? "").localeCompare(a.createdAt ?? ""));
  listEl.innerHTML = "";
  for (const r of sorted) {
    const att = r.attachments?.[0] ?? {};
    // Phase 7.0e refine v5: card を <div role="button"> に。renderTxStatusHtml が
    // 内部に <button> を返すため nested button の HTML 不正回避。
    const card = document.createElement("div");
    card.setAttribute("role", "button");
    card.tabIndex = 0;
    card.dataset.recordId = r.id;
    // アーカイブした記録 (2026-11-19) は古くて確定済みのものが多いので、 取引の確認 (tx status) はしない
    card.dataset.txid = r.archivedIn ? "" : (att.txId ?? "");
    if (r.archivedIn) card.dataset.archived = "1";
    card.style.cssText = `
      display: grid; grid-template-columns: auto 1fr auto; gap: 12px; align-items: center;
      padding: 12px 14px; background: var(--paper); border: 1px solid var(--line);
      border-radius: 10px; cursor: pointer; text-align: left; margin-bottom: 8px; width: 100%;
    `;
    const typeIcon = ({ receipt: "🧾", invoice: "📄", contract: "📜", medical: "🏥", custom: "📋" })[r.type] ?? "📋";
    const typeLabel = i18n_t(`app.records.type_${r.type}`) || r.type;
    const amountStr = (typeof r.amount === "number" && r.amount > 0)
      ? formatRecordAmount(r.amount, r.currency)
      : "—";

    const sizeStr = att.onChainBytes ? formatFileSize(att.onChainBytes) : (att.size ? formatFileSize(att.size) : "");
    const costStr = formatRecordAttachmentCost(att);   // trial は「¥X (お試し中・請求されません)」
    // Phase 7.0e refine v5: 既存 Vault 用 renderTxStatusHtml + txStatusCache を流用。
    // 確認前は「確認中」、bundling/pending/confirmed/received/error を正確表示。
    // クリックで window.openTxDetailModal (data-action delegation) → ViewBlock リンク + 再確認 button。
    const txStatusBadgeHtml = (att.txId && !r.archivedIn) ? renderTxStatusHtml(att.txId) : "";
    const archivedTagHtml = r.archivedIn
      ? `<span class="records-archived-tag" style="color:var(--muted);">${escapeHtml(i18n_t("app.records.archived_tag"))}</span>` : "";

    card.innerHTML = `
      <div style="font-size:24px;">${typeIcon}</div>
      <div>
        <div style="font-weight:600; font-size:14px;">${escapeHtml(r.counterparty || r.title || i18n_t("app.records.no_counterparty"))}</div>
        <div style="font-size:12px; color:var(--muted); margin-top:2px;">
          ${escapeHtml(r.date)} · ${escapeHtml(typeLabel)}
          ${r.description ? " · " + escapeHtml(r.description.slice(0, 40)) : ""}
        </div>
        <div style="font-size:11px; color:var(--muted); margin-top:4px; display:flex; gap:8px; align-items:center; flex-wrap:wrap;">
          ${sizeStr ? `<span>📎 ${escapeHtml(sizeStr)}</span>` : ""}
          ${costStr ? `<span style="color:var(--accent); font-weight:600;">💸 ${escapeHtml(costStr)}</span>` : ""}
          ${txStatusBadgeHtml}
          ${archivedTagHtml}
        </div>
      </div>
      <div style="font-weight:700; color:var(--accent); font-size:14px;">${escapeHtml(amountStr)}</div>
    `;
    // card click → record detail modal、ただし内部 tx-detail button への click は除外
    card.addEventListener("click", (e) => {
      if (e.target.closest("[data-action='open-tx-detail']")) return;
      openRecordDetail(r.id);
    });
    card.addEventListener("keydown", (e) => {
      if (e.target.closest("[data-action='open-tx-detail']")) return;
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        openRecordDetail(r.id);
      }
    });
    listEl.appendChild(card);
  }

  // Phase 7.0e refine v5: 各 record の tx status を実確認 (既存 pollTxStatusOnce 流用)。
  // 共有の txStatusCache 経由で renderTxStatusHtml は cache 更新後に正しく表示される。
  // confirmed (≥2 confirmations) は cache hit で skip、再 fetch 不要。
  pollAllRecordTxStatuses().catch(e => console.warn("[records] tx status poll failed:", e?.message));
}

// ---------------------------------------------------------------------
// 2026-11-19: アーカイブした記録 (records.chunks) を一覧・検索に出す。 一覧を描くたびに、 要るアーカイブ
//   (日付で絞っていれば範囲が重なるものだけ) を読み込み、 読めたら描き直す。 一覧の下に、 読み込み中・
//   読めなかった (もう一度) ・確定待ちを出す。 確定待ちのアーカイブは、 確定したら active から外して保存する。
// ---------------------------------------------------------------------
let _archLoadRunning = false;
let _archSettleRunning = false;
let _archSettleAt = 0;
function _archFilter() {
  return { dateFrom: _recordsFilter.dateFrom || "", dateTo: _recordsFilter.dateTo || "" };
}
function _afterRecordsListRender() {
  if (!state.vault) return;
  let st = null;
  try { st = archivedRecordsStatus(_archFilter()); } catch (_) { st = null; }
  // 本体の記録が無くても、 アーカイブを読み込み中なら「まだありません」は出さない
  if (st && (st.unloaded > 0 || _archLoadRunning) && getCurrentRecords(state.vault).length === 0) {
    document.getElementById("records-list-empty")?.classList.add("hidden");
  }
  _renderArchiveStatus();
  _ensureArchivesLoaded();
  _maybeSettlePendingChunks();
  // アーカイブのボタンの出し入れも、 一覧を描くたびに決める。 2026-11-19 まで、 下の [data-tab="records"] は
  //   どの要素にも当たらず (タブは id="tab-records")、 ボタンは件数が増えても出ていなかった。
  _maybeShowArchiveButton();
}
function _ensureArchivesLoaded({ retry = false } = {}) {
  if (!state.vault || _archLoadRunning) return;
  let st;
  try { st = archivedRecordsStatus(_archFilter()); } catch (_) { return; }
  if (st.unloaded === 0 && !(retry && st.failed > 0)) return;
  _archLoadRunning = true;
  _renderArchiveStatus();
  loadArchivedRecordsUI({ ..._archFilter(), retry })
    .then((r) => {
      _archLoadRunning = false;
      if (r.loadedNow > 0) renderRecordsList();
      else _renderArchiveStatus();
    })
    .catch((e) => {
      _archLoadRunning = false;
      console.warn("[archive] load failed:", e?.message || e);
      _renderArchiveStatus();
    });
}
function _renderArchiveStatus() {
  const listEl = document.getElementById("records-list");
  if (!listEl) return;
  let el = document.getElementById("records-archive-status");
  if (!el) {
    el = document.createElement("div");
    el.id = "records-archive-status";
    el.className = "hidden";
    el.style.cssText = "font-size:12px; color:var(--muted); margin:8px 0; display:grid; gap:6px;";
    listEl.insertAdjacentElement("afterend", el);
  }
  let st;
  try { st = archivedRecordsStatus(_archFilter()); } catch (_) { el.classList.add("hidden"); return; }
  const parts = [];
  if (_archLoadRunning || st.loading > 0) {
    parts.push(`<div data-archive-state="loading"><span class="spin"></span> ${escapeHtml(i18n_t("app.records.archive_loading", { count: st.unloadedCount }))}</div>`);
  }
  if (st.failed > 0) {
    parts.push(`<div data-archive-state="failed" style="color:var(--red);">${escapeHtml(i18n_t("app.records.archive_load_failed", { failed: st.failed }))} `
      + `<button type="button" class="btn-outline" data-action="archive-retry" style="padding:4px 8px; font-size:12px;">${escapeHtml(i18n_t("app.records.archive_retry"))}</button></div>`);
  }
  if (st.pending > 0) {
    parts.push(`<div data-archive-state="pending">${escapeHtml(i18n_t("app.records.archive_pending", { count: st.pending }))}</div>`);
  }
  el.innerHTML = parts.join("");
  el.classList.toggle("hidden", parts.length === 0);
  el.querySelector('[data-action="archive-retry"]')?.addEventListener("click", () => _ensureArchivesLoaded({ retry: true }));
}
function _maybeSettlePendingChunks({ force = false } = {}) {
  if (!state.vault || state.readOnly || _archSettleRunning) return;
  if (!(state.vault.records?.chunks ?? []).some((c) => c?.pending === true)) return;
  const now = Date.now();
  if (!force && now - _archSettleAt < 60_000) return;
  _archSettleAt = now;
  _archSettleRunning = true;
  settlePendingChunksUI()
    .then((r) => {
      _archSettleRunning = false;
      if (r.changed) {
        scheduleSave(state.vault);
        renderRecordsList();
      }
    })
    .catch((e) => {
      _archSettleRunning = false;
      console.warn("[archive] settle failed:", e?.message || e);
    });
}
// 確定待ちのアーカイブがあれば、 5 分ごとにも確かめる (一覧を開いていなくても)
setInterval(() => _maybeSettlePendingChunks(), 5 * 60 * 1000);
// 2026-11-20: 漏れの知らせがあるときに A を選んだら、 すぐに注意を出す (実行は上で止める)
document.querySelectorAll('input[name="rs-case"]').forEach((r) => r.addEventListener("change", () => {
  const err = document.getElementById("sec-rs-err");
  if (!err) return;
  const choice = document.querySelector('input[name="rs-case"]:checked')?.value || "A";
  if (_leakBlocksCaseA(choice)) {
    err.textContent = i18n_t("app.leak.need_case_b");
    err.classList.remove("hidden");
  } else if (err.textContent === i18n_t("app.leak.need_case_b")) {
    err.classList.add("hidden");
  }
}));
// 開けないアーカイブの一覧 (Recovery の Case B の確認に使う)
function _archiveListText(list) {
  return (list || []).map((a) => `・${a.dateFrom ?? "?"} – ${a.dateTo ?? "?"} (${a.count ?? "?"})`).join("\n");
}

/** Phase 7.0e refine v5: 各 record の txid に対して pollTxStatusOnce を発火 + cache 更新後に
 *  list 内 badge HTML を最小再描画。並列 max 4 (gateway 過負荷防止)。
 *  既に confirmed (≥2 confirmations) は cache hit でスキップ → 冗長 fetch ゼロ。 */
let _lastRecordsPollAt = 0;
const RECORDS_POLL_COOLDOWN_MS = 15_000;  // 15 秒間は重複 poll を抑止 (429 防止)
async function pollAllRecordTxStatuses({ force = false } = {}) {
  // Phase 7.0p hotfix: filter 入力 / tab 切替で renderRecordsList が連続 trigger されると
  // 全 record txs を毎回 poll → /api/balance 経由で 429 になる。短期 cooldown で抑制。
  // force=true (visibility 変化など) の場合は即時 poll。
  const now = Date.now();
  if (!force && (now - _lastRecordsPollAt) < RECORDS_POLL_COOLDOWN_MS) {
    return;
  }
  _lastRecordsPollAt = now;

  const cards = document.querySelectorAll("#records-list [data-record-id]");
  const txids = Array.from(new Set(
    Array.from(cards).map(c => c.dataset.txid).filter(Boolean)
  ));
  const todo = txids.filter(txid => {
    const cached = txStatusCache.get(txid);
    return !(cached?.state === "confirmed" && (cached.confirmations ?? 0) >= 2);
  });
  if (todo.length === 0) return;

  const queue = todo.slice();
  const concurrency = 4;
  let anyUpdated = false;
  const workers = Array.from({ length: concurrency }, async () => {
    while (queue.length > 0) {
      const txid = queue.shift();
      try {
        await pollTxStatusOnce(txid);
        anyUpdated = true;
      } catch (e) { /* skip individual fail */ }
    }
  });
  await Promise.all(workers);

  if (anyUpdated) updateRecordTxBadges();

  // bundling/pending/received 状態が残っていれば 30s 後に再 poll
  const stillPending = todo.some(txid => {
    const c = txStatusCache.get(txid);
    return c?.state === "bundling" || c?.state === "pending" || c?.state === "received";
  });
  if (stillPending) {
    if (_recordsTxPollTimer) clearTimeout(_recordsTxPollTimer);
    _recordsTxPollTimer = setTimeout(() => {
      _recordsTxPollTimer = null;
      // Phase 7.0p: 自前 30s timer は cooldown を bypass (意図的な再 poll)
      pollAllRecordTxStatuses({ force: true }).catch(() => {});
    }, 30_000);
  }
}
let _recordsTxPollTimer = null;

/** record list 内の tx badge HTML だけ最小再描画 (DOM jitter 防止)。 */
function updateRecordTxBadges() {
  const cards = document.querySelectorAll("#records-list [data-record-id]");
  for (const card of cards) {
    const txid = card.dataset.txid;
    if (!txid) continue;
    const oldBadge = card.querySelector("[data-action='open-tx-detail']");
    if (!oldBadge || oldBadge.dataset.txid !== txid) continue;
    const newWrapper = document.createElement("div");
    newWrapper.innerHTML = renderTxStatusHtml(txid);
    const newBadge = newWrapper.firstElementChild;
    if (newBadge) oldBadge.replaceWith(newBadge);
  }
}

/** Phase 7.0e refine: 1 record の実消費額 (USD micro) を locale-aware で format。
 *  ja → ¥X.XX (USD_PER_USD で換算)、他言語 → $X.XXXX。
 *  null や 0 のときは空文字 (table cluttering 防止)。 */
/**
 * Postpaid (2026-07-08): attachment のコスト表示を一元化。
 *   - 実費 > 0            → 「¥4.2」
 *   - trial 参考額 > 0    → 「¥4.2 (お試し中・請求されません)」
 *   - 0 円 (sponsored 等) → 非表示 (「¥0 (無料)」の clutter 廃止 — ユーザー指摘)
 */
function formatRecordAttachmentCost(att) {
  if (!att) return "";
  if (typeof att.consumedUsdMicro === "number" && att.consumedUsdMicro > 0) {
    return formatRecordConsumedCost(att.consumedUsdMicro);
  }
  if (typeof att.referenceUsdMicro === "number" && att.referenceUsdMicro > 0) {
    const s = formatRecordConsumedCost(att.referenceUsdMicro);
    return s ? `${s} (${i18n_t("app.label.trial_usage_prefix")})` : "";
  }
  return "";
}

function formatRecordConsumedCost(usdMicro) {
  if (usdMicro == null || usdMicro === 0) return "";
  const lang = i18n_getLang();
  if (usdMicro < 0) return "";  // ありえないがガード
  const usd = usdMicro / 1_000_000;
  if (lang === "ja") {
    const JPY_PER_USD = _jpyPerUsd();
    const jpy = usd * JPY_PER_USD;
    if (jpy < 1) return `¥${jpy.toFixed(2)}`;
    if (jpy < 10) return `¥${jpy.toFixed(2)}`;
    return `¥${jpy.toFixed(1)}`;
  }
  if (usd < 0.001) return `$${usd.toFixed(5)}`;
  if (usd < 0.01)  return `$${usd.toFixed(4)}`;
  if (usd < 1)    return `$${usd.toFixed(3)}`;
  return `$${usd.toFixed(2)}`;
}

// Phase 7.0e refine v5: 独自 cache / poll は撤廃、上の pollAllRecordTxStatuses が
// 既存 txStatusCache + pollTxStatusOnce を流用して動作する。

function formatRecordAmount(amount, currency) {
  try {
    const symbol = ({ USD: "$", JPY: "¥", EUR: "€", GBP: "£", CNY: "¥", KRW: "₩" })[currency] ?? (currency + " ");
    if (currency === "JPY" || currency === "KRW") {
      return `${symbol}${Math.round(amount).toLocaleString()}`;
    }
    return `${symbol}${amount.toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  } catch {
    return `${amount} ${currency}`;
  }
}

function escapeHtml(s) {
  if (s == null) return "";
  return String(s)
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

// ---- Add Record modal -------------------------------------------------
let _recordsPickedFile = null;  // File object

document.getElementById("records-add-btn")?.addEventListener("click", () => {
  _recordsPickedFile = null;
  // form リセット
  const todayIso = new Date().toISOString().slice(0, 10);
  setVal("records-m-type", "receipt");
  setVal("records-m-date", todayIso);
  setVal("records-m-amount", "");
  setVal("records-m-counterparty", "");
  setVal("records-m-title", "");
  setVal("records-m-description", "");
  setVal("records-m-tags", "");
  document.getElementById("records-file-prompt")?.classList.remove("hidden");
  document.getElementById("records-file-info")?.classList.add("hidden");
  document.getElementById("records-modal-error")?.classList.add("hidden");
  document.getElementById("records-upload-progress")?.classList.add("hidden");
  // Phase 7.0r-4: ファイル preview reset (modal 開き直し時)
  _clearRecordsFilePreview();
  // Phase 7.0r: OCR row reset (file 未選択 + key 未設定なら隠す)
  document.getElementById("records-ocr-row")?.classList.add("hidden");
  document.getElementById("records-ocr-progress")?.classList.add("hidden");
  document.getElementById("records-ocr-result")?.classList.add("hidden");
  const ocrBtn = document.getElementById("records-ocr-btn");
  if (ocrBtn) ocrBtn.disabled = false;
  // 保存ボタンを canWrite 状態に同期 (未登録/上限なら「登録して利用開始」等に)
  syncSaveButtonToCredits();
  document.getElementById("records-modal-bg")?.classList.remove("hidden");
});

document.getElementById("records-modal-cancel")?.addEventListener("click", () => {
  document.getElementById("records-modal-bg")?.classList.add("hidden");
  _recordsPickedFile = null;
  _clearRecordsFilePreview();
});

// Phase 7.0v-3: 圧縮ボタン click handler (image only, user-driven)
document.getElementById("records-compress-btn")?.addEventListener("click", async (e) => {
  e.stopPropagation();  // Phase 7.0v-4: file-drop に bubble させない (picker 再起動防止)
  if (!_recordsPickedFile) return;
  const btn = document.getElementById("records-compress-btn");
  const oversizeWarn = document.getElementById("records-file-size-warn");
  if (btn) {
    btn.disabled = true;
    btn.textContent = i18n_t("app.records.compressing") || "🗜️ 圧縮中…";
  }
  try {
    const { compressImageIfNeeded } = await import("/lib/image-compress.js?v=2d299d83");
    // 1 MB 以下も圧縮可能にするため、現在 size より少し小さい maxBytes を target に
    const target = Math.min(800 * 1024, Math.max(150 * 1024, Math.floor(_recordsPickedFile.size * 0.5)));
    const result = await compressImageIfNeeded(_recordsPickedFile, { maxBytes: target });
    if (result.compressed) {
      _recordsPickedFile = result.file;
      const orig = formatFileSize(result.originalSize);
      const comp = formatFileSize(result.compressedSize);
      setText("records-file-name", result.file.name);
      setText("records-file-size", `${comp} ⬇️ ${orig}`);
      setText("records-file-type", result.file.type);
      _renderRecordsFilePreview(result.file);
      if (btn) {
        const tmpl = i18n_t("app.records.compress_btn_done") || "✅ 圧縮済 ({orig} → {comp}) — もう一度押して再圧縮可";
        btn.textContent = tmpl.replace("{orig}", orig).replace("{comp}", comp);
        btn.disabled = false;
      }
      // 1 MB 超警告を消す (圧縮で 1 MB 以下になっていれば)
      if (result.file.size <= 1024 * 1024) {
        oversizeWarn?.classList.add("hidden");
      }
      document.getElementById("records-modal-error")?.classList.add("hidden");
    } else {
      if (btn) {
        btn.textContent = i18n_t("app.records.compress_btn_failed") || "🗜️ 圧縮できませんでした (decode 不可な形式の可能性)";
        btn.disabled = false;
      }
      showRecordsModalError(
        i18n_t("app.records.compress_decode_fail") || "画像の decode に失敗しました (HEIC を対応外環境で開いた等)"
      );
    }
  } catch (e) {
    console.error("[records] compress click failed:", e);
    if (btn) {
      btn.textContent = i18n_t("app.records.compress_btn_error") || "🗜️ 圧縮失敗";
      btn.disabled = false;
    }
    showRecordsModalError(
      (i18n_t("app.records.compress_error") || "圧縮中エラー") + ": " + (e?.message ?? String(e))
    );
  }
});

// Phase 7.0v-4: 別のファイル選択 (明示切替) — 既存 preview を clear して picker を開く
document.getElementById("records-file-replace")?.addEventListener("click", (e) => {
  e.stopPropagation();
  // state reset
  _recordsPickedFile = null;
  _clearRecordsFilePreview();
  // UI reset
  document.getElementById("records-file-prompt")?.classList.remove("hidden");
  document.getElementById("records-file-info")?.classList.add("hidden");
  document.getElementById("records-modal-error")?.classList.add("hidden");
  document.getElementById("records-file-size-warn")?.classList.add("hidden");
  document.getElementById("records-file-actions")?.classList.add("hidden");
  document.getElementById("records-ocr-row")?.classList.add("hidden");
  // 直接 picker を開く (file-drop click handler は _recordsPickedFile が null なので OK)
  document.getElementById("records-file-input")?.click();
});

// File input handler
document.getElementById("records-file-drop")?.addEventListener("click", (e) => {
  // Phase 7.0v-4: ファイル選択済の場合は picker を開かない (圧縮ボタン等の click が
  // bubble up して再 picker が出る bug 防止)。'別のファイル' ボタンで明示的に切替。
  if (_recordsPickedFile) return;
  // 既存 preview 内の link/button click は stopPropagation 済 (preview-open 等)
  document.getElementById("records-file-input")?.click();
});

document.getElementById("records-file-input")?.addEventListener("change", (e) => {
  const f = e.target.files?.[0];
  if (f) handleRecordsFilePicked(f);
});

// Drag & drop
const dropZone = document.getElementById("records-file-drop");
if (dropZone) {
  ["dragenter", "dragover"].forEach(ev => dropZone.addEventListener(ev, (e) => {
    e.preventDefault(); e.stopPropagation();
    dropZone.style.borderColor = "var(--accent)";
  }));
  ["dragleave", "drop"].forEach(ev => dropZone.addEventListener(ev, (e) => {
    e.preventDefault(); e.stopPropagation();
    dropZone.style.borderColor = "var(--line)";
  }));
  dropZone.addEventListener("drop", (e) => {
    const f = e.dataTransfer?.files?.[0];
    if (f) handleRecordsFilePicked(f);
  });
}

function handleRecordsFilePicked(file) {
  // Phase 7.0v-3: 自動圧縮を撤廃、user-driven 圧縮へ。
  //   - 即 preview + サイズ表示 (圧縮しない)
  //   - 1 MB 超 → 警告表示 (image なら圧縮ボタン誘導、それ以外なら error)
  //   - 圧縮ボタン click で初めて圧縮を実行
  //   - 1 MB 以下 image でも圧縮可 (ユーザー選択)
  const MAX_BYTES = 1024 * 1024;            // 保存上限
  const MAX_RAW_BYTES = 30 * 1024 * 1024;   // 受付上限 30 MB (Live Photo / ProRAW 対策)

  if (file.size > MAX_RAW_BYTES) {
    showRecordsModalError(i18n_t("app.records.error_too_large", { max: "30 MB" }));
    return;
  }

  const imageExtRe = /\.(jpe?g|png|webp|gif|heic|heif|bmp|tiff?|avif)$/i;
  const isImage = file.type.startsWith("image/") || imageExtRe.test(file.name || "");

  // 即 preview + size 表示 (圧縮なし)
  _recordsPickedFile = file;
  document.getElementById("records-file-prompt")?.classList.add("hidden");
  document.getElementById("records-file-info")?.classList.remove("hidden");
  setText("records-file-name", file.name);
  setText("records-file-size", formatFileSize(file.size));
  setText("records-file-type", file.type || "(unknown)");
  document.getElementById("records-modal-error")?.classList.add("hidden");
  _renderRecordsFilePreview(file);

  // 圧縮アクションエリアの表示制御
  const actionsEl = document.getElementById("records-file-actions");
  const compressBtn = document.getElementById("records-compress-btn");
  const oversizeWarn = document.getElementById("records-file-size-warn");
  const oversize = file.size > MAX_BYTES;

  if (isImage) {
    actionsEl?.classList.remove("hidden");
    if (compressBtn) {
      compressBtn.classList.remove("hidden");
      const tmpl = i18n_t("app.records.compress_btn_label") || "🗜️ 圧縮する ({size} → 通常 200-500 KB)";
      compressBtn.textContent = tmpl.replace("{size}", formatFileSize(file.size));
      compressBtn.disabled = false;
    }
  } else {
    actionsEl?.classList.add("hidden");
    compressBtn?.classList.add("hidden");
  }

  // 1 MB 超の警告
  if (oversize) {
    oversizeWarn?.classList.remove("hidden");
    if (oversizeWarn) {
      oversizeWarn.textContent = isImage
        ? (i18n_t("app.records.oversize_image_hint") || "⚠️ 1 MB 超 — 圧縮ボタンで小さくしてください")
        : (i18n_t("app.records.oversize_other_hint") || "⚠️ 1 MB 超 — 保存できません (画像のみ圧縮可、その他は手動で縮小してください)");
    }
  } else {
    oversizeWarn?.classList.add("hidden");
  }

  // Phase 7.0v-4: ファイル名を Document title に自動 prefill (空欄時のみ、 user 入力を上書きしない)。
  //   OCR が動けば後で OCR 抽出結果に上書きされる (= 上位優先)。 これで「取引先 or タイトル必須」
  //   検証は実質常に通る → submit 時のエラーで mobile 下部スクロールが消える。
  try {
    const titleEl = document.getElementById("records-m-title");
    if (titleEl && !titleEl.value.trim() && file.name) {
      // 拡張子を 1 つだけ削る (例 "Invoice-2026-05.pdf" → "Invoice-2026-05")
      const baseName = file.name.replace(/\.[^.\/]+$/, "").trim();
      if (baseName) titleEl.value = baseName.slice(0, 256);
    }
  } catch (e) { /* prefill 失敗は致命的でない */ }

  // OCR ボタン表示 (圧縮するかしないかに関わらず image/PDF + key 設定済 で表示)
  const ocrRow = document.getElementById("records-ocr-row");
  if (ocrRow) {
    const isOcrCandidate = isImage || file.type === "application/pdf";
    if (isOcrCandidate && _getOpenaiApiKey() && !_ocrBlockedByStorefront()) {
      ocrRow.classList.remove("hidden");
      document.getElementById("records-ocr-progress")?.classList.add("hidden");
      document.getElementById("records-ocr-result")?.classList.add("hidden");
      const btn = document.getElementById("records-ocr-btn");
      if (btn) btn.disabled = false;
    } else {
      ocrRow.classList.add("hidden");
    }
  }
}

function formatFileSize(bytes) {
  if (bytes < 1024) return bytes + " B";
  if (bytes < 1024 * 1024) return (bytes / 1024).toFixed(1) + " KB";
  return (bytes / 1024 / 1024).toFixed(2) + " MB";
}

function showRecordsModalError(msg, focusFieldId = null) {
  const el = document.getElementById("records-modal-error");
  if (!el) return;
  el.textContent = msg;
  el.classList.remove("hidden");
  // Phase 7.0v-4: モバイルでもエラーが見えるよう該当フィールドへ scroll + focus、
  //   エラー要素自体も viewport 内へ。
  try {
    const target = focusFieldId ? document.getElementById(focusFieldId) : el;
    if (target) {
      target.scrollIntoView({ behavior: "smooth", block: "center" });
      if (focusFieldId) {
        // focus は scroll 完了後で十分。 即 focus すると iOS で virtual keyboard が
        // scroll を妨げることがある。
        setTimeout(() => { target.focus(); }, 350);
      }
    }
  } catch (e) { /* scroll/focus 失敗は致命的でない */ }
}

function setVal(id, v) { const el = document.getElementById(id); if (el) el.value = v; }
function setText(id, v) { const el = document.getElementById(id); if (el) el.textContent = v; }

// Save handler
document.getElementById("records-modal-save")?.addEventListener("click", async () => {
  const errEl = document.getElementById("records-modal-error");
  errEl?.classList.add("hidden");

  // 購入 CTA モード (未登録 / 利用上限) → 最新状態を確認してから購入モーダルへ
  const recBtnCheck = document.getElementById("records-modal-save");
  if (recBtnCheck?.dataset.purchaseMode) {
    try { await refreshHeader(); } catch {}
    if (recBtnCheck.dataset.purchaseMode) {
      window.openPurchasePackModal?.();
      return;
    }
  }

  if (!_recordsPickedFile) {
    showRecordsModalError(i18n_t("app.records.error_no_file"));
    return;
  }
  // Phase 7.0v-3: 1 MB validate at save time (user-driven compression)
  const SAVE_MAX_BYTES = 1024 * 1024;
  if (_recordsPickedFile.size > SAVE_MAX_BYTES) {
    showRecordsModalError(
      i18n_t("app.records.error_save_too_large")
        || "ファイルが 1 MB を超えています。画像は 🗜️ 圧縮ボタンで縮小してから保存してください。"
    );
    return;
  }
  const type        = document.getElementById("records-m-type")?.value;
  const date        = document.getElementById("records-m-date")?.value;
  const currency    = document.getElementById("records-m-currency")?.value;
  const amountRaw   = document.getElementById("records-m-amount")?.value;
  const counterparty = document.getElementById("records-m-counterparty")?.value?.trim();
  const title       = document.getElementById("records-m-title")?.value?.trim();
  const description = document.getElementById("records-m-description")?.value?.trim();
  const tagsRaw     = document.getElementById("records-m-tags")?.value?.trim();

  if (!date) { showRecordsModalError(i18n_t("app.records.error_no_date"), "records-m-date"); return; }
  // Phase 7.0r-8: counterparty OR title のどちらか必須
  // Phase 7.0v-4: title はファイル名で auto-prefill されているのでほぼ常に通るはず。
  //   それでも空なら counterparty 側へ scroll/focus する (ファイルが name 無し等)。
  if (!counterparty && !title) {
    showRecordsModalError(
      i18n_t("app.records.error_no_cp_or_title") || "取引先または書類名のどちらかは必須です",
      "records-m-counterparty"
    );
    return;
  }

  const amount = amountRaw ? Number(amountRaw) : null;
  if (amountRaw && (!Number.isFinite(amount) || amount < 0)) {
    showRecordsModalError(i18n_t("app.records.error_bad_amount"));
    return;
  }
  const tags = tagsRaw ? tagsRaw.split(/[,、]/).map(s => s.trim()).filter(Boolean) : [];

  // 2026-11: ファイル本体はこのあとすぐ Arweave に書き込まれ消せないので、先に確認する。
  //   確認したら本体と一覧 (vault) を続けて書き込み、一覧の更新を書き込み待ちに残さない
  //   (残したまま離れると、書き込み済みなのにどこからも見えないファイルになる)。
  if (await openWriteConfirm("file", { fileName: _recordsPickedFile.name }) !== "write") return;

  // Show progress indicator
  const saveBtn = document.getElementById("records-modal-save");
  if (saveBtn) saveBtn.disabled = true;
  document.getElementById("records-upload-progress")?.classList.remove("hidden");

  try {
    const buf = await _recordsPickedFile.arrayBuffer();
    const fileBytes = new Uint8Array(buf);
    await addRecordUI({
      fileBytes,
      mimeType: _recordsPickedFile.type,
      type,
      date,
      amount,
      currency,
      counterparty,
      title,
      description,
      tags,
      filename: _recordsPickedFile.name,
    });
    // 成功 → modal 閉じる + 一覧再描画
    document.getElementById("records-modal-bg")?.classList.add("hidden");
    _recordsPickedFile = null;
    // Phase 7.0e refine v12 (yamaki 指摘):
    //   header 上部の TX は **vault の TX** であるべき。file の txid は記録 card 側に
    //   表示されるが、上部 TX badge は「現在の vault が Arweave 上のどの版か」を表す。
    //   よって state.latestTxId は file write 後も触らず、vault save 完了後に
    //   updateSaveStatusBadge (save-debounce callback) が新 vault txid で update する。
    //
    //   _session.latestTxId は addRecordUI 内 hotfix で file txid に update されている
    //   (server 側 KV の latestTxId と同期、optimistic lock 用)。これは header 表示には使わない。
    //   header は state.latestTxId (= 直近 vault save の txid) を見る。

    // Phase 7.0e refine v11 / 2026-11: 一覧 (vault) も確認済みなので、続けてその場で書き込む。
    // 書き込み待ちのほかの変更も一緒に書かれる (確認画面にそう出している)。
    scheduleSave(state.vault);
    flushSaveDebounce().catch(() => {});

    renderRecordsList();
    toast(i18n_t("app.records.toast_added"), "");
    // refreshHeader: server から最新 balance + estimated writes を取得して UI 同期。
    // state.latestTxId は変更しない (vault save 後に save-debounce callback が更新)
    // ので、header の TX badge は「以前の vault txid」のまま表示される (vault は未変更だから正しい)。
    refreshHeader().catch(() => {});
  } catch (e) {
    console.error("[records] addRecord failed:", e);
    // Phase 7.5ZE: insufficient_credits の場合は textContent ではなく innerHTML で
    //   購入 CTA リンクを表示 (= 旧版は <a href=...> が raw text で出ていた)
    if (e?.code === "registration_required" || e?.code === "insufficient_credits" || e?.status === 402) {
      const errEl2 = document.getElementById("records-modal-error");
      if (errEl2) {
        _absorbPostpaidAccount(e?.account);   // 最新の owed/canWrite を state へ + header 更新
        errEl2.innerHTML = (e?.code === "registration_required")
          ? i18n_t("app.error.registration_required_cta", { cta: purchaseCtaHtml() })
          : i18n_t("app.error.insufficient_credits_cta", { cta: purchaseCtaHtml() });
        errEl2.classList.remove("hidden");
        syncSaveButtonToCredits();   // ボタンも「登録して利用開始」等に切替
      }
    } else if (_isStorageOutageError(e)) {
      // 2026-07-12: 保存先ストレージの一時障害。ファイルは <100KiB に縮小できないので
      //   縮小フォールバック対象外 = 正直に「一時障害・未保存・後で再試行」を伝える。
      showRecordsModalError(i18n_t("app.error.storage_outage"));
    } else {
      showRecordsModalError(e?.message ?? "Upload failed");
    }
  } finally {
    if (saveBtn) saveBtn.disabled = false;
    document.getElementById("records-upload-progress")?.classList.add("hidden");
  }
});

// ---- Record detail modal ----------------------------------------------
async function openRecordDetail(recordId) {
  // Phase 7.0g: corrections 適用後の current view を表示。削除済 (tombstone) はそもそも一覧に出ない。
  const records = state.vault ? getCurrentRecords(state.vault) : [];
  const r = records.find(x => x.id === recordId);
  if (!r) return;
  _currentDetailRecordId = recordId;

  // メタ表示
  const titleEl = document.getElementById("records-detail-title");
  if (titleEl) titleEl.textContent = r.counterparty || r.title || i18n_t("app.records.no_counterparty");
  const meta = document.getElementById("records-detail-meta");
  if (meta) {
    const amountStr = (typeof r.amount === "number" && r.amount > 0) ? formatRecordAmount(r.amount, r.currency) : "—";
    meta.innerHTML = `
      <div><strong>${escapeHtml(i18n_t("app.records.field_type"))}:</strong> ${escapeHtml(i18n_t(`app.records.type_${r.type}`) || r.type)}</div>
      <div><strong>${escapeHtml(i18n_t("app.records.field_date"))}:</strong> ${escapeHtml(r.date)}</div>
      <div><strong>${escapeHtml(i18n_t("app.records.field_amount"))}:</strong> ${escapeHtml(amountStr)}</div>
      ${r.counterparty ? `<div><strong>${escapeHtml(i18n_t("app.records.field_counterparty"))}:</strong> ${escapeHtml(r.counterparty)}</div>` : ""}
      ${r.title ? `<div><strong>${escapeHtml(i18n_t("app.records.field_title"))}:</strong> ${escapeHtml(r.title)}</div>` : ""}
      ${r.description ? `<div><strong>${escapeHtml(i18n_t("app.records.field_description"))}:</strong> ${escapeHtml(r.description)}</div>` : ""}
      ${(r.tags?.length) ? `<div><strong>${escapeHtml(i18n_t("app.records.field_tags"))}:</strong> ${r.tags.map(t => `<span style="display:inline-block; padding:2px 6px; background:var(--paper); border:1px solid var(--line); border-radius:6px; font-size:12px; margin-right:4px;">${escapeHtml(t)}</span>`).join("")}</div>` : ""}
      ${r.createdAt ? `<div><strong>${escapeHtml(i18n_t("app.records.field_created_at") || "Written at")}:</strong> ${escapeHtml(new Date(r.createdAt).toLocaleString())}</div>` : ""}
      <div style="margin-top:8px; padding:8px 10px; background:var(--paper); border-radius:6px; font-size:12px; color:var(--muted); border:1px solid var(--line);">
        <div style="display:flex; gap:14px; flex-wrap:wrap; align-items:center;">
          ${formatRecordAttachmentCost(r.attachments?.[0]) ? `<span style="color:var(--accent); font-weight:600;">💸 ${escapeHtml(i18n_t("app.records.field_cost") || "Cost")}: ${escapeHtml(formatRecordAttachmentCost(r.attachments[0]))}</span>` : ""}
          ${r.attachments?.[0]?.onChainBytes ? `<span>📎 ${escapeHtml(i18n_t("app.records.field_onchain_size") || "On-chain")}: ${escapeHtml(formatFileSize(r.attachments[0].onChainBytes))}</span>` : (r.attachments?.[0]?.size ? `<span>📎 ${escapeHtml(formatFileSize(r.attachments[0].size))}</span>` : "")}
        </div>
        <div style="margin-top:6px;">
          Arweave tx: <code style="font-size:11px;">${escapeHtml(r.attachments?.[0]?.txId ?? "")}</code>
        </div>
        ${r.attachments?.[0]?.sha256 ? `<div style="margin-top:4px; font-size:11px; word-break:break-all;"><strong>SHA-256:</strong> <code style="font-size:10px;">${escapeHtml(r.attachments[0].sha256)}</code></div>` : ""}
      </div>
      ${(r.version ?? 1) > 1 ? `<div style="margin-top:6px;"><span style="display:inline-block; padding:2px 8px; background:#fef3c7; color:#92400e; border-radius:6px; font-size:11px; font-weight:600;">${escapeHtml(i18n_t("app.records.corrected_badge") || "訂正済")} v${r.version}</span></div>` : ""}
    `;
  }

  // ファイル preview (lazy load) + Tx status (one-shot)
  const previewEl = document.getElementById("records-detail-preview");
  if (previewEl) {
    previewEl.innerHTML = `<div style="text-align:center; padding:30px; color:var(--muted);">${escapeHtml(i18n_t("app.records.loading_file"))}</div>`;
  }

  document.getElementById("records-detail-bg")?.classList.remove("hidden");

  // ファイル名 (download attribute と表示用)
  const att = r.attachments?.[0] ?? {};
  const safeFilename = (att.filename || `record-${r.id.slice(0, 8)}.${(att.mimeType ?? "").split("/")[1] ?? "bin"}`)
    .replace(/[\\/:*?"<>|]/g, "_");

  // 旧 blob URL があれば revoke (重複生成防止)
  if (_currentDetailBlobUrl) {
    try { URL.revokeObjectURL(_currentDetailBlobUrl); } catch {}
    _currentDetailBlobUrl = null;
  }

  try {
    const { bytes, mimeType } = await fetchRecordFileUI(recordId);
    const blob = new Blob([bytes], { type: mimeType });
    const url = URL.createObjectURL(blob);
    _currentDetailBlobUrl = url;
    _currentDetailBlob = blob;            // 保存で fetch を挟まず直接 share するため保持
    _currentDetailFilename = safeFilename;

    if (previewEl) {
      // Download は <button> にして、クリック直後に同期で arpassSaveBlob を呼ぶ。
      //   (iOS の navigator.share は「操作直後に同期呼出」が必須。 fetch を挟むと
      //    権限が切れて共有シートが出ず「何も起こらない」状態になっていた。)
      const downloadBtnHtml = `
        <div style="display:flex; gap:8px; margin-bottom:12px; flex-wrap:wrap;">
          <button type="button" id="records-detail-save-btn" class="btn-outline"
             style="padding:8px 14px; display:inline-flex; align-items:center; gap:6px; cursor:pointer;">
            ⬇️ <span data-i18n="app.records.btn_download">Download</span> (${escapeHtml(safeFilename)})
          </button>
        </div>
      `;

      // 形式別プレビュー
      let previewBlock = "";
      if (mimeType === "application/pdf") {
        // <embed> は CSP object-src \'none\' で block。<iframe> + frame-src blob: で OK
        previewBlock = `<iframe src="${url}#toolbar=1" type="application/pdf"
                              style="width:100%; height:520px; border:1px solid var(--line); border-radius:8px;"
                              title="PDF preview"></iframe>`;
      } else if (mimeType.startsWith("image/")) {
        previewBlock = `<img src="${url}" alt="receipt"
                             style="max-width:100%; max-height:520px; border:1px solid var(--line); border-radius:8px; display:block;" />`;
      } else {
        previewBlock = `<div style="padding:20px; background:var(--paper); border-radius:8px; color:var(--muted);">
          ${escapeHtml(i18n_t("app.records.no_inline_preview"))}
        </div>`;
      }
      previewEl.innerHTML = downloadBtnHtml + previewBlock;
      const _saveBtn = previewEl.querySelector("#records-detail-save-btn");
      if (_saveBtn) {
        _saveBtn.addEventListener("click", () => {
          // 同期呼出を保つため fetch を挟まず保持済み Blob を直接渡す
          arpassSaveBlob(_currentDetailBlob, _currentDetailFilename);
        });
      }
      try { if (typeof applyTranslations === "function") applyTranslations(previewEl); } catch {}
    }
  } catch (e) {
    console.error("[records] fetchRecordFile failed:", e);
    if (previewEl) {
      previewEl.innerHTML = `<div style="color:var(--red); padding:20px;">${escapeHtml(i18n_t("app.records.error_load_failed"))}: ${escapeHtml(e?.message ?? "")}</div>`;
    }
  }

  // Phase 7.0e refine v3 fix: vault.records.active は書込み成功後にのみ追加される。
  // Arweave 確定状態の再チェックは冗長 (Turbo 経由で書いた以上 L1 到達は決定論的)。
  // → 詳細 modal でも tx status check を撤廃、Arweave gateway への呼出ゼロ。
}

// Detail modal の blob URL / Blob 本体 / ファイル名を保持 (close 時に revoke, 保存で使用)
let _currentDetailBlobUrl = null;
let _currentDetailBlob = null;
let _currentDetailFilename = "download";
// Phase 7.0g: 詳細 modal で開いている record の id (edit/delete handler から参照)
let _currentDetailRecordId = null;

document.getElementById("records-detail-close")?.addEventListener("click", () => {
  document.getElementById("records-detail-bg")?.classList.add("hidden");
  _currentDetailRecordId = null;
  // Phase 7.0e fix: blob URL を確実に GC するため revoke
  if (_currentDetailBlobUrl) {
    try { URL.revokeObjectURL(_currentDetailBlobUrl); } catch {}
    _currentDetailBlobUrl = null;
  }
});

// =====================================================================
// Native/standalone shell の「新しいタブで開く」罠を回避 (2026-07-10)
// -----------------------------------------------------------------
// インストール済み PWA / iOS ネイティブ殻 (WKWebView) には「新しいタブ」が
// 無いため、blob: を target="_blank" で開くと単一 WebView がその blob に遷移
// し、CSV 等が小さな生テキストで全画面表示され戻れなくなる (閉じるボタン無し)。
// standalone のときは、こうしたクリックを同コンテナ内の Download リンクと同じ
// ダウンロードに変換する (ブラウザでは従来どおり新規タブ/DL のまま)。
// =====================================================================
// =====================================================================
// 全ダウンロードの共通保存ヘルパー (2026-07-10)
// -----------------------------------------------------------------
// iOS ネイティブ殻 (WKWebView) は <a download> を「無視」して blob へ画面遷移
// してしまう (CSV/JSON 等が全画面 raw 表示になり戻れない)。 iOS では Web Share
// API (共有シート →「ファイルに保存」) で保存する。 それ以外 (desktop / Android
// TWA / PWA) は従来どおり <a download>。 アプリ内の全ダウンロードはこの
// arpassSaveBlob() を通すこと (= 「ダウンロード系は全部同じ症状」への集約対策)。
// =====================================================================
function _isIOSNativeShell() {
  try {
    const mh = window.webkit && window.webkit.messageHandlers;
    return !!(mh && (mh.arpassPurchase || mh.arpassHwkey || mh.arpassAutofill));
  } catch { return false; }
}
// 2026-07-16: App Store 審査 2.3.10 対応。 iOS 殻の中では他プラットフォーム(Android/Windows)
//   への言及を消し、 対応端末表記を Apple 系のみに差し替える。 i18n 適用後 + 言語変更時に呼ぶ。
function _applyIOSShellDeviceText() {
  if (!_isIOSNativeShell()) return;
  try {
    const el = document.querySelector('[data-i18n-html="app.create.hint_devices"]');
    if (el && typeof i18n_t === "function") { const v = i18n_t("app.create.hint_devices_ios"); if (v && v !== "app.create.hint_devices_ios") el.innerHTML = v; }
  } catch (_) {}
  try {
    const el2 = document.querySelector('[data-i18n="app.create.unsupported_browser_desc"]');
    if (el2 && typeof i18n_t === "function") { const v = i18n_t("app.create.unsupported_browser_desc_ios"); if (v && v !== "app.create.unsupported_browser_desc_ios") el2.textContent = v; }
  } catch (_) {}
}
function _isAppShell() {
  if (_isIOSNativeShell()) return true;
  try {
    const mm = window.matchMedia;
    if (mm && (mm("(display-mode: standalone)").matches || mm("(display-mode: fullscreen)").matches)) return true;
  } catch {}
  return !!window.navigator.standalone;
}
// =====================================================================
// 2026-07-13: 「気に入ったら評価を」ナッジ (リンク版・審査不要)
//   ネイティブのアプリ内レビューシートは TWA から呼べないため、 ストアページを
//   開くリンク方式。 成功体験直後 (保存成功) にだけ、 戻ってきた満足層に限定して
//   最大 30 日に 1 回。 desktop / 通常ブラウザには出さない。 フォールバック中は出さない。
// ENABLED: ストア公開までは false。 公開確認後に true にして staging→main で解禁する
//   (未公開だと Play/App Store のリンクが 404 になるため、 それまで一切表示しない)
// 2026-12-07: 両ストアに出たが ENABLED は false のまま。 勝手に出る「評価してください」の小窓は Apple の審査ガイドライン
//   5.6.1 で禁止されているため。 評価は設定の中のボタン (renderRateLinks、 #rate-app-card) から行う。
const _RATE = { ENABLED: false, KEY: "arpass.rate.v1", ANDROID_PKG: "io.arpass.twa", IOS_APP_ID: "6768276918", CAP_MS: 30 * 864e5, MIN_ENTRIES: 3 };
function _rateLoad() { try { return JSON.parse(localStorage.getItem(_RATE.KEY) || "{}"); } catch { return {}; } }
function _rateSave(o) { try { localStorage.setItem(_RATE.KEY, JSON.stringify(o)); } catch {} }
function _rateToday() { return new Date().toISOString().slice(0, 10); }
function _isAndroidTWA() { try { return String(document.referrer || "").startsWith("android-app://" + _RATE.ANDROID_PKG); } catch { return false; } }
function _ratePlatform() { if (_isIOSNativeShell()) return "ios"; if (_isAndroidTWA()) return "android"; return null; }
function _rateOpenStore(platform) {
  try {
    if (platform === "android") window.open("https://play.google.com/store/apps/details?id=" + _RATE.ANDROID_PKG, "_blank", "noopener");
    else window.open("https://apps.apple.com/app/id" + _RATE.IOS_APP_ID, "_blank", "noopener");
  } catch (_) {}
}
function _rateRemoveBanner() { try { document.getElementById("rate-nudge")?.remove(); } catch (_) {} }
function _showRateBanner(platform) {
  _rateRemoveBanner();
  const b = document.createElement("div");
  b.id = "rate-nudge";
  b.style.cssText = "position:fixed;left:50%;bottom:16px;transform:translateX(-50%);z-index:99999;max-width:92vw;width:420px;background:#fff;color:#111;border:1px solid #e5e7eb;border-radius:12px;box-shadow:0 8px 30px rgba(0,0,0,.18);padding:14px 16px;font:14px/1.5 system-ui,sans-serif";
  const msg = document.createElement("div");
  msg.textContent = i18n_t("app.rate.prompt") || "arpass を気に入っていただけましたか？ ストアでの評価が開発の大きな励みになります。";
  msg.style.marginBottom = "10px";
  const row = document.createElement("div");
  row.style.cssText = "display:flex;gap:8px;flex-wrap:wrap;justify-content:flex-end";
  const mk = (label, kind) => { const el = document.createElement("button"); el.type = "button"; el.textContent = label;
    el.style.cssText = "font:13px system-ui,sans-serif;padding:7px 12px;border-radius:8px;cursor:pointer;border:" + (kind === "cta" ? "0;background:#0a84ff;color:#fff" : "1px solid #d1d5db;background:#f9fafb;color:#374151"); return el; };
  const cta = mk(i18n_t("app.rate.cta") || "評価する", "cta");
  const later = mk(i18n_t("app.rate.later") || "後で", "sub");
  const never = mk(i18n_t("app.rate.never") || "今後表示しない", "sub");
  cta.onclick = () => { const st = _rateLoad(); st.state = "done"; _rateSave(st); _rateOpenStore(platform); _rateRemoveBanner(); };
  later.onclick = () => { _rateRemoveBanner(); };  // snoozeUntil は表示時に既に 30 日設定済み
  never.onclick = () => { const st = _rateLoad(); st.state = "never"; _rateSave(st); _rateRemoveBanner(); };
  row.appendChild(never); row.appendChild(later); row.appendChild(cta);
  b.appendChild(msg); b.appendChild(row);
  (document.body || document.documentElement).appendChild(b);
}
function maybeShowRateNudge() {
  if (!_RATE.ENABLED) return;                              // ストア公開まで無効
  const platform = _ratePlatform();
  if (!platform) return;                                   // desktop / 通常ブラウザ → 出さない
  const st = _rateLoad();
  if (st.state === "never" || st.state === "done") return; // 既に評価 or 拒否
  const now = Date.now();
  if (st.snoozeUntil && now < st.snoozeUntil) return;      // スヌーズ中
  if (st.shownAt && now - st.shownAt < _RATE.CAP_MS) return; // 30 日上限
  if (!st.firstSeenDay) { st.firstSeenDay = _rateToday(); _rateSave(st); return; } // 初日は記録のみ
  if (st.firstSeenDay === _rateToday()) return;            // 戻りセッション ゲート (別日に再訪した層に限定)
  const entries = state.vault?.entries?.length ?? 0;
  if (entries < _RATE.MIN_ENTRIES) return;                 // 価値を体験した層に限定
  try { if (typeof currentRestoredFromHistory === "function" && currentRestoredFromHistory()) return; } catch {} // フォールバック中は出さない
  _showRateBanner(platform);
  st.shownAt = now; st.snoozeUntil = now + _RATE.CAP_MS; _rateSave(st);
}
function _downloadBlobViaAnchor(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.style.display = "none";
  a.setAttribute("data-arpass-native-dl", "1"); // interceptor 再入防止マーク
  document.body.appendChild(a);
  a.click();
  setTimeout(() => { try { a.remove(); } catch {} try { URL.revokeObjectURL(url); } catch {} }, 3000);
}
// アプリ内のあらゆる「保存/ダウンロード」はこれを通す。
async function arpassSaveBlob(blob, filename) {
  const name = filename || "download";
  if (_isIOSNativeShell()) {
    // iOS WKWebView: Web Share API (共有シート →「ファイルに保存」)。
    //   ※ navigator.share は「ユーザー操作直後に同期呼出」が必須なので、
    //     呼出元は fetch 等の await を挟まず in-memory Blob を渡すこと。
    try {
      const file = new File([blob], name, { type: (blob && blob.type) || "application/octet-stream" });
      if (navigator.canShare && navigator.canShare({ files: [file] })) {
        await navigator.share({ files: [file], title: name });
        return;
      }
      // canShare 非対応: この WKWebView は Web Share (files) 未対応。
      //   純 Web では保存手段が無いため、 ネイティブ保存ブリッジが必要な旨を通知。
      try { toast(i18n_t("app.records.save_unsupported") || "この端末では共有シートからの保存に未対応です。アプリの更新をお待ちください。", "warn", 6000); } catch {}
      return;
    } catch (e) {
      if (e && e.name === "AbortError") return; // ユーザーがシートを閉じた
      // NotAllowedError 等 → 通知して終了 (download にしても iOS では表示になる)
      try { toast(i18n_t("app.records.save_failed") || "保存に失敗しました。もう一度お試しください。", "warn", 5000); } catch {}
      return;
    }
  }
  _downloadBlobViaAnchor(blob, name);
}
// rendered な blob: アンカー (records-detail の Download / 新しいタブで開く、
//   ファイル一覧の Download 等) を アプリ殻で横取りして arpassSaveBlob へ回す。
//   自前で発行した download (data-arpass-native-dl) は素通しして再入を防ぐ。
(function () {
  document.addEventListener("click", function (ev) {
    if (!_isAppShell()) return;
    const t = ev.target;
    const a = t && t.closest && t.closest('a[href^="blob:"]');
    if (!a) return;
    if (a.getAttribute("data-arpass-native-dl") === "1") return;
    ev.preventDefault();
    ev.stopPropagation();
    const container = a.closest("#records-detail-preview, #records-file-preview") || document;
    const dlSibling = container.querySelector("a[download]");
    const name = a.getAttribute("download")
      || (dlSibling && dlSibling.getAttribute("download"))
      || "download";
    (async () => {
      try {
        const resp = await fetch(a.href);
        const blob = await resp.blob();
        await arpassSaveBlob(blob, name);
      } catch (e) { /* noop */ }
    })();
  }, true); // capture phase: 他 handler より先に横取り
})();

// ---- 既存 lock handler から records-modal も clear するように補強 -----
// Phase 6.8.34 の lock handler を後追いで拡張するのは難しいので、
// initial show 時に records-modal も hidden 化する保証だけ追加。
// (既に showView で他 view 表示時は state クリアされているので追加処理は不要)



// =====================================================================
// Phase 7.0f: Records 検索/フィルタ (Option C: simple + detailed)
// =====================================================================
//
// 法律要件 (電子帳簿保存法) を満たす検索:
//   - 取引年月日 (date)、取引金額 (amount)、取引先 (counterparty) で検索
//   - 範囲指定 (日付 / 金額)
//   - 複合検索 (2 項目以上の組合わせ AND)
//
// UI:
//   - quick search 1 行 (counterparty / description / type / date / amount に
//     fuzzy match) — 普段使い
//   - 折りたたみ「詳細フィルタ」(🎛️ ボタン) — 税務調査時の証跡
//   - 両方 AND 適用

const _recordsFilter = {
  quick: "",          // quick search (1 行)
  dateFrom: "",       // YYYY-MM-DD
  dateTo: "",
  amountMin: null,
  amountMax: null,
  counterparty: "",
  type: "",           // "" = all
  tags: "",           // comma-separated, "tag1,tag2" → 各 tag が含まれるかチェック
};

/** 全 records から filter 適用後の subset を返す (renderRecordsList から呼ばれる)。 */
function applyRecordsFilter(records) {
  const f = _recordsFilter;
  const quick = f.quick.trim();
  const quickN = quick ? normalizeCounterparty(quick) : "";  // 日本語正規化

  return records.filter(r => {
    // 詳細 filter (date 範囲)
    if (f.dateFrom && (r.date ?? "") < f.dateFrom) return false;
    if (f.dateTo   && (r.date ?? "") > f.dateTo)   return false;

    // 詳細 filter (amount 範囲)
    if (Number.isFinite(f.amountMin) && (typeof r.amount !== "number" || r.amount < f.amountMin)) return false;
    if (Number.isFinite(f.amountMax) && (typeof r.amount !== "number" || r.amount > f.amountMax)) return false;

    // 詳細 filter (counterparty / title 部分一致 OR 検索、日本語正規化)
    if (f.counterparty.trim()) {
      const cN = normalizeCounterparty(f.counterparty);
      const rN = normalizeCounterparty(r.counterparty ?? "") + " " + normalizeCounterparty(r.counterpartyAlias ?? "")
                + " " + normalizeCounterparty(r.title ?? "") + " " + normalizeCounterparty(r.titleAlias ?? "");
      if (!rN.includes(cN)) return false;
    }

    // 詳細 filter (type)
    if (f.type && r.type !== f.type) return false;

    // 詳細 filter (tags) — 入力された全 tag が含まれる AND
    if (f.tags.trim()) {
      const wantTags = f.tags.split(/[,、]/).map(s => s.trim().toLowerCase()).filter(Boolean);
      const recTags = (r.tags ?? []).map(t => String(t).toLowerCase());
      if (!wantTags.every(want => recTags.some(rt => rt.includes(want)))) return false;
    }

    // quick search (counterparty / description / type / date / amount にまたがる fuzzy)
    if (quick) {
      const haystack = [
        normalizeCounterparty(r.counterparty ?? ""),
        normalizeCounterparty(r.counterpartyAlias ?? ""),
        normalizeCounterparty(r.title ?? ""),
        normalizeCounterparty(r.titleAlias ?? ""),
        normalizeCounterparty(r.description ?? ""),
        r.type ?? "",
        r.date ?? "",
        typeof r.amount === "number" ? String(r.amount) : "",
        (r.tags ?? []).join(" ").toLowerCase(),
      ].join(" ");
      if (!haystack.includes(quickN)) return false;
    }

    return true;
  });
}

/** Filter UI の入力値を _recordsFilter に sync して renderRecordsList を呼ぶ。 */
function _readFilterInputsAndRender() {
  _recordsFilter.quick        = document.getElementById("records-search")?.value ?? "";
  _recordsFilter.dateFrom     = document.getElementById("records-filter-date-from")?.value ?? "";
  _recordsFilter.dateTo       = document.getElementById("records-filter-date-to")?.value ?? "";
  const minRaw = document.getElementById("records-filter-amount-min")?.value;
  const maxRaw = document.getElementById("records-filter-amount-max")?.value;
  _recordsFilter.amountMin    = (minRaw === "" || minRaw == null) ? null : Number(minRaw);
  _recordsFilter.amountMax    = (maxRaw === "" || maxRaw == null) ? null : Number(maxRaw);
  _recordsFilter.counterparty = document.getElementById("records-filter-counterparty")?.value ?? "";
  _recordsFilter.type         = document.getElementById("records-filter-type")?.value ?? "";
  _recordsFilter.tags         = document.getElementById("records-filter-tags")?.value ?? "";
  renderRecordsList();
}

function _clearRecordsFilter() {
  for (const id of [
    "records-search",
    "records-filter-date-from", "records-filter-date-to",
    "records-filter-amount-min", "records-filter-amount-max",
    "records-filter-counterparty",
    "records-filter-tags",
  ]) {
    const el = document.getElementById(id);
    if (el) el.value = "";
  }
  const typeEl = document.getElementById("records-filter-type");
  if (typeEl) typeEl.value = "";
  _readFilterInputsAndRender();
}

/** "N / M 件" 表示。フィルタ適用時のみ詳細 panel に出す。 */
function updateRecordsFilterCount(shown, total) {
  const el = document.getElementById("records-filter-count");
  if (!el) return;
  if (shown === total) {
    el.textContent = i18n_t("app.records.filter_count_all", { n: total });
  } else {
    el.textContent = i18n_t("app.records.filter_count_filtered", { n: shown, total });
  }
}

// ---- Event wiring ----
// quick search input (debounce 200ms)
let _recordsSearchDebounce = null;
document.getElementById("records-search")?.addEventListener("input", () => {
  if (_recordsSearchDebounce) clearTimeout(_recordsSearchDebounce);
  _recordsSearchDebounce = setTimeout(() => {
    _recordsSearchDebounce = null;
    _readFilterInputsAndRender();
  }, 200);
});

// 詳細フィルタトグル
document.getElementById("records-filter-toggle")?.addEventListener("click", () => {
  const panel = document.getElementById("records-filter-panel");
  if (!panel) return;
  panel.classList.toggle("hidden");
});

// 各詳細フィルタ入力 (input / change で即適用)
for (const id of [
  "records-filter-date-from", "records-filter-date-to",
  "records-filter-amount-min", "records-filter-amount-max",
  "records-filter-counterparty",
  "records-filter-type",
  "records-filter-tags",
]) {
  const el = document.getElementById(id);
  if (!el) continue;
  el.addEventListener("input",  () => _readFilterInputsAndRender());
  el.addEventListener("change", () => _readFilterInputsAndRender());
}

// Clear ボタン
document.getElementById("records-filter-clear")?.addEventListener("click", () => _clearRecordsFilter());


// =====================================================================
// Phase 7.0g: 訂正 / 削除 / 履歴 (electronic bookkeeping law audit trail)
// =====================================================================
//
// 詳細 modal の「✏️ Edit」「🗑️ Delete」「📜 History」ボタンの handler。
// すべて _currentDetailRecordId を起点に動作する。

// ---- Edit (訂正) modal ----------------------------------------------
function _openEditModal() {
  if (!_currentDetailRecordId) return;
  const r = (state.vault ? getCurrentRecords(state.vault) : []).find(x => x.id === _currentDetailRecordId);
  if (!r) return;
  // 現行値で pre-fill
  setVal("records-e-type",        r.type ?? "receipt");
  setVal("records-e-date",        r.date ?? "");
  setVal("records-e-currency",    r.currency ?? "USD");
  setVal("records-e-amount",      typeof r.amount === "number" ? String(r.amount) : "");
  setVal("records-e-counterparty", r.counterparty ?? "");
  setVal("records-e-title",        r.title ?? "");
  setVal("records-e-description", r.description ?? "");
  setVal("records-e-tags",        Array.isArray(r.tags) ? r.tags.join(", ") : "");
  setVal("records-e-reason",      "");
  document.getElementById("records-edit-error")?.classList.add("hidden");
  document.getElementById("records-edit-bg")?.classList.remove("hidden");
}

function _showEditError(msg) {
  const el = document.getElementById("records-edit-error");
  if (!el) return;
  el.textContent = msg;
  el.classList.remove("hidden");
}

document.getElementById("records-detail-edit")?.addEventListener("click", () => {
  _openEditModal();
});

document.getElementById("records-edit-cancel")?.addEventListener("click", () => {
  document.getElementById("records-edit-bg")?.classList.add("hidden");
});

document.getElementById("records-edit-save")?.addEventListener("click", async () => {
  if (!_currentDetailRecordId) return;
  const reason = (document.getElementById("records-e-reason")?.value ?? "").trim();
  if (!reason) {
    _showEditError(i18n_t("app.records.edit_reason_required") || "訂正理由は必須です (法律要件)");
    return;
  }
  // 現行値と比較して、変更された field のみ送信
  const r = (state.vault ? getCurrentRecords(state.vault) : []).find(x => x.id === _currentDetailRecordId);
  if (!r) return;

  const newType        = document.getElementById("records-e-type")?.value ?? "";
  const newDate        = document.getElementById("records-e-date")?.value ?? "";
  const newCurrency    = document.getElementById("records-e-currency")?.value ?? "";
  const newAmountRaw   = document.getElementById("records-e-amount")?.value ?? "";
  const newAmount      = newAmountRaw === "" ? null : Number(newAmountRaw);
  const newCounterparty = (document.getElementById("records-e-counterparty")?.value ?? "").trim();
  const newTitle        = (document.getElementById("records-e-title")?.value ?? "").trim();
  const newDescription = (document.getElementById("records-e-description")?.value ?? "").trim();
  const newTagsRaw     = (document.getElementById("records-e-tags")?.value ?? "").trim();
  const newTags        = newTagsRaw ? newTagsRaw.split(/[,、]/).map(s => s.trim()).filter(Boolean) : [];

  const updates = {};
  if (newType        !== r.type)         updates.type = newType;
  if (newDate        !== (r.date ?? "")) updates.date = newDate;
  if (newCurrency    !== (r.currency ?? ""))         updates.currency = newCurrency;
  if ((newAmount ?? null) !== (r.amount ?? null))    updates.amount = newAmount;
  if (newCounterparty !== (r.counterparty ?? ""))    updates.counterparty = newCounterparty;
  if (newTitle        !== (r.title ?? ""))           updates.title = newTitle;
  if (newDescription !== (r.description ?? ""))      updates.description = newDescription;
  if (JSON.stringify(newTags) !== JSON.stringify(r.tags ?? [])) updates.tags = newTags;

  if (Object.keys(updates).length === 0) {
    _showEditError(i18n_t("app.records.edit_no_changes") || "変更がありません");
    return;
  }

  const saveBtn = document.getElementById("records-edit-save");
  if (saveBtn) saveBtn.disabled = true;
  try {
    await correctRecordUI(_currentDetailRecordId, updates, reason);
    // vault は memory のみ更新 → debounce save
    scheduleSave(state.vault);
    document.getElementById("records-edit-bg")?.classList.add("hidden");
    document.getElementById("records-detail-bg")?.classList.add("hidden");
    if (_currentDetailBlobUrl) {
      try { URL.revokeObjectURL(_currentDetailBlobUrl); } catch {}
      _currentDetailBlobUrl = null;
    }
    _currentDetailRecordId = null;
    renderRecordsList();
  } catch (e) {
    // Phase 7.5ZE: insufficient_credits 専用ハンドリング — HTML CTA を innerHTML で表示
    if (e?.code === "insufficient_credits" || e?.status === 402) {
      const editErr = document.getElementById("records-edit-error");
      if (editErr) {
        const newCredits = e?.account?.estimatedWrites;
        if (typeof newCredits === "number") {
          state.credits = newCredits;
          if (typeof e.account.perWriteUsd === "number") state.perWriteUsd = e.account.perWriteUsd;
      if (typeof e.account.perWriteUsdBase === "number") state.perWriteUsdBase = e.account.perWriteUsdBase;
          refreshHeader().catch(() => {});
        }
        editErr.innerHTML = i18n_t("app.error.insufficient_credits_cta", { cta: purchaseCtaHtml() });
        editErr.classList.remove("hidden");
      }
    } else {
      _showEditError(e?.message ?? String(e));
    }
  } finally {
    if (saveBtn) saveBtn.disabled = false;
  }
});

// ---- Delete (論理削除) modal ----------------------------------------
function _openDeleteModal() {
  if (!_currentDetailRecordId) return;
  setVal("records-d-reason", "");
  document.getElementById("records-delete-error")?.classList.add("hidden");
  document.getElementById("records-delete-bg")?.classList.remove("hidden");
}

function _showDeleteError(msg) {
  const el = document.getElementById("records-delete-error");
  if (!el) return;
  el.textContent = msg;
  el.classList.remove("hidden");
}

document.getElementById("records-detail-delete")?.addEventListener("click", () => {
  _openDeleteModal();
});

document.getElementById("records-delete-cancel")?.addEventListener("click", () => {
  document.getElementById("records-delete-bg")?.classList.add("hidden");
});

document.getElementById("records-delete-confirm")?.addEventListener("click", async () => {
  if (!_currentDetailRecordId) return;
  const reason = (document.getElementById("records-d-reason")?.value ?? "").trim();
  if (!reason) {
    _showDeleteError(i18n_t("app.records.delete_reason_required") || "削除理由は必須です (法律要件)");
    return;
  }
  const btn = document.getElementById("records-delete-confirm");
  if (btn) btn.disabled = true;
  try {
    await deleteRecordUI(_currentDetailRecordId, reason);
    scheduleSave(state.vault);
    document.getElementById("records-delete-bg")?.classList.add("hidden");
    document.getElementById("records-detail-bg")?.classList.add("hidden");
    if (_currentDetailBlobUrl) {
      try { URL.revokeObjectURL(_currentDetailBlobUrl); } catch {}
      _currentDetailBlobUrl = null;
    }
    _currentDetailRecordId = null;
    renderRecordsList();
  } catch (e) {
    _showDeleteError(e?.message ?? String(e));
  } finally {
    if (btn) btn.disabled = false;
  }
});

// ---- History (audit log) modal --------------------------------------
function _openHistoryModal() {
  if (!_currentDetailRecordId) return;
  const entries = getRecordHistory(_currentDetailRecordId);
  const listEl = document.getElementById("records-history-list");
  if (!listEl) return;

  if (entries.length === 0) {
    listEl.innerHTML = `<div style="padding:20px; color:var(--muted); text-align:center;">${escapeHtml(i18n_t("app.records.history_empty") || "履歴なし")}</div>`;
  } else {
    const actionLabel = (a) => ({
      create:  i18n_t("app.records.history_action_create")  || "作成",
      correct: i18n_t("app.records.history_action_correct") || "訂正",
      delete:  i18n_t("app.records.history_action_delete")  || "削除",
    })[a] || a;

    const actionColor = (a) => ({
      create:  { bg: "#dcfce7", fg: "#166534" },
      correct: { bg: "#fef3c7", fg: "#92400e" },
      delete:  { bg: "#fee2e2", fg: "#991b1b" },
    })[a] || { bg: "var(--paper)", fg: "var(--ink)" };

    // create entry のコストを attachment から取得 (record-specific)
    const r = (state.vault ? getCurrentRecords(state.vault) : []).find(x => x.id === _currentDetailRecordId);
    const createdCostStr = formatRecordAttachmentCost(r?.attachments?.[0]);
    const createdSize = r?.attachments?.[0]?.onChainBytes ?? r?.attachments?.[0]?.size ?? 0;

    listEl.innerHTML = entries.map(e => {
      const c = actionColor(e.action);
      const at = e.at ? new Date(e.at).toLocaleString() : "";
      const fields = Array.isArray(e.fields) && e.fields.length > 0
        ? `<div style="margin-top:4px; font-size:11px; color:var(--muted);">${escapeHtml(i18n_t("app.records.history_fields") || "変更 fields")}: ${e.fields.map(f => escapeHtml(f)).join(", ")}</div>`
        : "";
      const reason = e.reason
        ? `<div style="margin-top:4px;"><strong style="font-size:11px; color:var(--muted);">${escapeHtml(i18n_t("app.records.history_reason") || "理由")}:</strong> ${escapeHtml(e.reason)}</div>`
        : "";
      // Phase 7.0p: create entry に書込み時コスト + on-chain size を表示 (audit 用途)
      // correct/delete は vault 更新のみで個別の Arweave write を伴わない (debounce 共有)。
      const cost = (e.action === "create" && createdCostStr)
        ? `<div style="margin-top:4px; font-size:11px;"><span style="color:var(--accent); font-weight:600;">💸 ${escapeHtml(i18n_t("app.records.field_cost") || "Cost")}: ${escapeHtml(createdCostStr)}</span>${createdSize ? ` <span style="color:var(--muted);"> · 📎 ${escapeHtml(formatFileSize(createdSize))}</span>` : ""}</div>`
        : "";
      return `<div style="border:1px solid var(--line); border-radius:8px; padding:10px; margin-bottom:8px; background:var(--paper);">
        <div style="display:flex; gap:8px; align-items:center;">
          <span style="display:inline-block; padding:2px 10px; background:${c.bg}; color:${c.fg}; border-radius:6px; font-size:11px; font-weight:600;">
            ${escapeHtml(actionLabel(e.action))}${e.version ? ` v${e.version}` : ""}
          </span>
          <span style="font-size:12px; color:var(--muted);">${escapeHtml(at)}</span>
        </div>
        ${cost}
        ${fields}
        ${reason}
      </div>`;
    }).join("");
  }

  document.getElementById("records-history-bg")?.classList.remove("hidden");
}

document.getElementById("records-detail-history")?.addEventListener("click", () => {
  _openHistoryModal();
});

document.getElementById("records-history-close")?.addEventListener("click", () => {
  document.getElementById("records-history-bg")?.classList.add("hidden");
});


// =====================================================================
// Phase 7.0i: chunks overflow + lazy load (LSM-style archival)
// =====================================================================
//
// active[] が大きくなった時、UI から手動 sealing できる「🗄️ Archive」ボタン。
// 自動 sealing は今のところ off (誤操作防止) — user が threshold 超え警告を
// 確認してから明示的に archive する流れ。

const ARCHIVE_RECOMMEND_THRESHOLD = 500;
const ARCHIVE_KEEP_RECENT = 100;
// アーカイブのボタンの出し入れ。 2026-11-19 に一度隠し (八巻さん「ボタンを隠して直して」)、 同じ日に直して戻した:
//   - アーカイブした記録は一覧・検索・詳細・ダウンロード・CSV・訂正と削除に出る (vault-client の loadArchivedRecordsUI)。
//   - 新しい封の形 (v4) は、 中のファイル鍵をチャンク鍵で包むので、 Recovery の Case B / 業務の K1 移行のあとも開ける。
//   - 封をしたあと、 Arweave で確定するまで記録は本体 (active) にも残す。
//   - 緊急ツール (web と Python) もアーカイブを読む。
//   また問題が見つかったら false にすれば、 件数に関係なくボタンを出さない (すでにあるアーカイブには触らない)。
const ARCHIVE_BUTTON_ENABLED = true;

// 封をする候補の数 (確定待ちのアーカイブに入っている記録は、 本体に残っていても数えない)
function _archiveCandidateCount() {
  const recs = state.vault?.records;
  if (!recs) return 0;
  const pendingIds = new Set();
  for (const c of recs.chunks ?? []) {
    if (c?.pending === true) for (const id of (Array.isArray(c.itemIds) ? c.itemIds : [])) pendingIds.add(id);
  }
  return (recs.active ?? []).filter((r) => !pendingIds.has(r?.id)).length;
}

// archive ボタンの表示制御 (renderRecordsList の最後に呼ぶ)
function _maybeShowArchiveButton() {
  const btn = document.getElementById("records-archive-btn");
  if (!btn) return;
  const activeCount = _archiveCandidateCount();
  if (ARCHIVE_BUTTON_ENABLED && !state.readOnly && activeCount >= ARCHIVE_RECOMMEND_THRESHOLD) {
    btn.classList.remove("hidden");
    btn.title = i18n_t("app.records.archive_btn_title", { count: activeCount, keep: ARCHIVE_KEEP_RECENT })
      || `${activeCount} records — archive older entries (keep ${ARCHIVE_KEEP_RECENT} recent)`;
  } else {
    btn.classList.add("hidden");
  }
}

// renderRecordsList の最後で _maybeShowArchiveButton を呼ぶよう、wrapping 関数で hook
const _origRenderRecordsList = renderRecordsList;
// renderRecordsList 自体は後付け wrap が困難 (function declaration)。代わりに
// renderRecordsList の呼び出し箇所すべてで明示的に _maybeShowArchiveButton を呼ぶ
// のは保守困難なので、archive button toggle を tab 切替時 + scheduleSave 後の
// re-render 等で都度評価する。MVP としては tab 切替時に評価。

// Records タブを開いた時に archive button 状態を更新
document.querySelectorAll('[data-tab="records"]').forEach(el => {
  el.addEventListener("click", () => {
    setTimeout(_maybeShowArchiveButton, 50);
  });
});

document.getElementById("records-archive-btn")?.addEventListener("click", async () => {
  if (!ARCHIVE_BUTTON_ENABLED || !state.vault) return;
  const activeCount = _archiveCandidateCount();
  const sealCount = activeCount - ARCHIVE_KEEP_RECENT;
  if (sealCount <= 0) {
    return;
  }
  const confirmMsg = i18n_t("app.records.archive_confirm", { sealCount, keep: ARCHIVE_KEEP_RECENT })
    || `${sealCount} 件の古い records を 1 つの暗号化 chunk として Arweave にアーカイブし、active には直近 ${ARCHIVE_KEEP_RECENT} 件のみ残します。\n\n料金: chunk size に応じて 1 回分の Arweave 書込み費用がかかります。\n\n続行しますか？`;
  if (!confirm(confirmMsg)) return;

  const btn = document.getElementById("records-archive-btn");
  if (btn) btn.disabled = true;
  try {
    const { chunkRef, sealed } = await sealOldestChunkUI({
      threshold: ARCHIVE_RECOMMEND_THRESHOLD,
      keepRecent: ARCHIVE_KEEP_RECENT,
    });
    if (chunkRef) {
      // chunk write は server-side latestTxId KV を bump 済 → vault save も必要
      scheduleSave(state.vault);
      alert(i18n_t("app.records.archive_done", { sealed, range: `${chunkRef.range.dateFrom} ~ ${chunkRef.range.dateTo}` })
        || `${sealed} 件をアーカイブしました (${chunkRef.range.dateFrom} ~ ${chunkRef.range.dateTo})`);
      renderRecordsList();
      _maybeShowArchiveButton();
    }
  } catch (e) {
    console.error("[archive] failed:", e);
    alert((i18n_t("app.records.archive_error") || "アーカイブ失敗") + ": " + (e?.message ?? String(e)));
  } finally {
    if (btn) btn.disabled = false;
  }
});

// 起動時にも archive button を評価 (unlock 後 records タブ表示済の場合)
window.addEventListener("load", () => setTimeout(_maybeShowArchiveButton, 500));


// =====================================================================
// Phase 7.0r-4: Records modal ファイル preview (image / PDF サムネイル)
// =====================================================================

let _recordsFilePreviewBlobUrl = null;

function _renderRecordsFilePreview(file) {
  const previewEl = document.getElementById("records-file-preview");
  if (!previewEl) return;
  // 旧 blob URL を revoke (memory leak 防止)
  if (_recordsFilePreviewBlobUrl) {
    try { URL.revokeObjectURL(_recordsFilePreviewBlobUrl); } catch {}
    _recordsFilePreviewBlobUrl = null;
  }
  const url = URL.createObjectURL(file);
  _recordsFilePreviewBlobUrl = url;

  // Phase 7.0r-5: クリックすると新タブでフルサイズ表示。
  //   parent (#records-file-drop) は click でファイルピッカーを開く handler が
  //   付いているので、preview からの click event を stopPropagation して
  //   ピッカーの誤起動を防ぐ。
  const openLinkLabel = i18n_t("app.records.preview_open_in_tab") || "🔗 新しいタブで開く";

  if (file.type.startsWith("image/")) {
    previewEl.innerHTML = `
      <a href="${url}" target="_blank" rel="noopener"
         data-action="preview-open"
         style="display:inline-block; margin-top:8px; cursor:zoom-in;"
         title="${escape(openLinkLabel)}">
        <img src="${url}" alt="preview"
             style="max-width:100%; max-height:140px; border:1px solid var(--line); border-radius:6px; display:block;" />
      </a>
      <a href="${url}" target="_blank" rel="noopener"
         data-action="preview-open"
         style="display:inline-block; margin-top:6px; font-size:12px; color:var(--accent); text-decoration:none;">
        ${escape(openLinkLabel)}
      </a>
    `;
  } else if (file.type === "application/pdf") {
    previewEl.innerHTML = `
      <div data-action="preview-open" style="margin-top:8px;">
        <iframe src="${url}#toolbar=0&navpanes=0&view=FitH"
                style="width:100%; height:160px; border:1px solid var(--line); border-radius:6px; display:block;"
                title="PDF preview"></iframe>
        <a href="${url}" target="_blank" rel="noopener"
           data-action="preview-open"
           style="display:inline-block; margin-top:6px; font-size:12px; color:var(--accent); text-decoration:none;">
          ${escape(openLinkLabel)}
        </a>
      </div>
    `;
  } else if (
    file.type.startsWith("text/") ||
    file.type === "application/json" ||
    file.type === "application/xml" ||
    /\.(txt|md|csv|tsv|json|xml|log|js|ts|py|sh|yaml|yml)$/i.test(file.name || "")
  ) {
    // Phase 7.0t: テキスト系は先頭 4KB を <pre> でプレビュー。
    file.slice(0, 4096).text().then(snippet => {
      const trimmed = snippet.length === 4096 ? snippet + "\n…" : snippet;
      const safeSnippet = escape(trimmed);
      previewEl.innerHTML = `
        <pre data-action="preview-open"
             style="margin-top:8px; max-height:160px; overflow:auto; padding:8px 10px; background:var(--paper); border:1px solid var(--line); border-radius:6px; font-size:11px; line-height:1.5; white-space:pre-wrap; word-break:break-all; font-family:'SF Mono',Menlo,Consolas,monospace; color:var(--ink);">${safeSnippet}</pre>
        <a href="${url}" target="_blank" rel="noopener"
           data-action="preview-open"
           style="display:inline-block; margin-top:6px; font-size:12px; color:var(--accent); text-decoration:none;">
          ${escape(openLinkLabel)}
        </a>
      `;
      previewEl.querySelectorAll('[data-action="preview-open"]').forEach(el => {
        el.addEventListener("click", (e) => e.stopPropagation());
      });
    }).catch(() => {
      previewEl.innerHTML = "";
    });
  } else {
    // Phase 7.0t: その他 (Word/Excel/binary 等) は file icon + ダウンロードリンク
    const iconForType = (t, name) => {
      const n = (name || "").toLowerCase();
      if (n.endsWith(".docx") || n.endsWith(".doc")) return "📝";
      if (n.endsWith(".xlsx") || n.endsWith(".xls")) return "📊";
      if (n.endsWith(".pptx") || n.endsWith(".ppt")) return "📽️";
      if (n.endsWith(".zip") || n.endsWith(".7z") || n.endsWith(".tar") || n.endsWith(".gz")) return "🗜️";
      if (t.startsWith("audio/")) return "🎵";
      if (t.startsWith("video/")) return "🎬";
      return "📎";
    };
    const icon = iconForType(file.type, file.name);
    const noPreviewLabel = i18n_t("app.records.preview_not_available") || "プレビューはこの形式に未対応です";
    previewEl.innerHTML = `
      <div data-action="preview-open"
           style="margin-top:8px; padding:14px; background:var(--paper); border:1px solid var(--line); border-radius:6px; display:flex; gap:12px; align-items:center;">
        <div style="font-size:32px;">${icon}</div>
        <div style="flex:1; font-size:12px; color:var(--muted);">
          ${escape(noPreviewLabel)}
        </div>
        <a href="${url}" target="_blank" rel="noopener"
           data-action="preview-open"
           download="${escape(file.name || 'file')}"
           style="font-size:12px; color:var(--accent); text-decoration:none;">
          ⬇ ${escape(i18n_t("app.records.btn_download") || "ダウンロード")}
        </a>
      </div>
    `;
  }

  // preview 領域内の click は parent の file-picker handler に bubble させない
  previewEl.querySelectorAll('[data-action="preview-open"]').forEach(el => {
    el.addEventListener("click", (e) => e.stopPropagation());
  });
}

function _clearRecordsFilePreview() {
  if (_recordsFilePreviewBlobUrl) {
    try { URL.revokeObjectURL(_recordsFilePreviewBlobUrl); } catch {}
    _recordsFilePreviewBlobUrl = null;
  }
  const previewEl = document.getElementById("records-file-preview");
  if (previewEl) previewEl.innerHTML = "";
}


// =====================================================================
// Phase 7.0r: BYO-key OCR (OpenAI gpt-4o-mini)
// =====================================================================
//
// ユーザー所有の OpenAI API キーで領収書画像から date/amount/counterparty を
// 自動抽出。画像は browser → OpenAI 直送、Arpass server を経由しない。
//
// API キーの保管:
//   vault.entries に hidden flag 付きで保存 (entries 一覧には出ない)。
//   site = "__arpass.openai.apiKey" (sentinel、UI 上は使わない)。
//   pw   = sk-... (MEK で encrypted、Arweave に書込み済)。
//   Lock で消滅、再 unlock で復活、Recovery でも復元 OK。

const OPENAI_KEY_ENTRY_SITE = "__arpass.openai.apiKey";

// 中国本土の App Store 版では OCR (OpenAI) を出さない (App Review 5 / 2026-11-03)。
// iOS アプリは document start で __arpassStorefront = "pending" を置き、StoreKit の国
// (ISO 3166-1 alpha-3、取れなければ "") が分かると上書きして "arpass-storefront" を投げる。
// iOS アプリでは国が分かるまで隠す。iOS アプリ以外 (undefined) はこれまでどおり出す。
function _ocrBlockedByStorefront() {
  const s = globalThis.__arpassStorefront;
  if (s === undefined) return false;
  return !/^[A-Z]{3}$/.test(String(s)) || s === "CHN";
}

function _applyOcrStorefrontGate() {
  const blocked = _ocrBlockedByStorefront();
  document.getElementById("ocr-settings-section")?.classList.toggle("hidden", blocked);
  if (blocked) document.getElementById("records-ocr-row")?.classList.add("hidden");
}
_applyOcrStorefrontGate();
window.addEventListener("arpass-storefront", _applyOcrStorefrontGate);

/** vault から OpenAI key を取得 (見つからなければ null)。 */
function _getOpenaiApiKey() {
  const entries = state.vault?.entries ?? [];
  const e = entries.find(x => x.hidden && x.site === OPENAI_KEY_ENTRY_SITE);
  return e?.pw ?? null;
}

/** vault に OpenAI key を保存 (既存があれば update、無ければ新規)。 */
function _setOpenaiApiKey(apiKey) {
  if (!state.vault) return;
  if (!Array.isArray(state.vault.entries)) state.vault.entries = [];
  const now = new Date().toISOString();
  const idx = state.vault.entries.findIndex(x => x.hidden && x.site === OPENAI_KEY_ENTRY_SITE);
  if (idx >= 0) {
    state.vault.entries[idx] = { ...state.vault.entries[idx], pw: apiKey, updatedAt: now };
  } else {
    state.vault.entries.push({
      id: newEntryId(),
      site: OPENAI_KEY_ENTRY_SITE,
      url: "https://platform.openai.com/",
      user: "openai-api-key",
      pw: apiKey,
      notes: "Phase 7.0r: BYO-key OCR — DO NOT delete via passwords UI",
      hidden: true,                  // ← 一覧から除外する目印
      createdAt: now,
      updatedAt: now,
    });
  }
  scheduleSave(state.vault);
}

/** vault から OpenAI key を削除。 */
function _clearOpenaiApiKey() {
  if (!state.vault) return;
  if (!Array.isArray(state.vault.entries)) return;
  state.vault.entries = state.vault.entries.filter(x => !(x.hidden && x.site === OPENAI_KEY_ENTRY_SITE));
  scheduleSave(state.vault);
}

// ---- Settings UI: OCR key 入力 / 保存 / 削除 ----
function _refreshOcrKeyStatus() {
  const statusEl = document.getElementById("ocr-key-status");
  const inputEl = document.getElementById("ocr-key-input");
  const errEl = document.getElementById("ocr-key-error");
  if (!statusEl) return;
  const key = _getOpenaiApiKey();
  errEl?.classList.add("hidden");
  if (key) {
    const masked = key.slice(0, 7) + "..." + key.slice(-4);
    statusEl.innerHTML = `<span style="color:var(--green);">✅ ${escape(i18n_t("app.settings.ocr_active") || "設定済")}</span> <code style="font-size:11px; color:var(--muted);">${escape(masked)}</code>`;
    if (inputEl) inputEl.value = "";
  } else {
    statusEl.innerHTML = `<span style="color:var(--muted);">${escape(i18n_t("app.settings.ocr_not_set") || "未設定 — OCR 機能は無効")}</span>`;
  }
}

document.getElementById("settings-btn")?.addEventListener("click", () => {
  // settings modal が開いた時 status を refresh (既存 click ハンドラに加えて)
  setTimeout(_refreshOcrKeyStatus, 50);
});

document.getElementById("ocr-key-save")?.addEventListener("click", async () => {
  const inputEl = document.getElementById("ocr-key-input");
  const errEl = document.getElementById("ocr-key-error");
  const saveBtn = document.getElementById("ocr-key-save");
  if (!inputEl || _ocrBlockedByStorefront()) return;
  const key = inputEl.value.trim();
  if (!key) {
    if (errEl) {
      errEl.textContent = i18n_t("app.settings.ocr_err_empty") || "API キーを入力してください";
      errEl.classList.remove("hidden");
    }
    return;
  }
  if (saveBtn) saveBtn.disabled = true;
  errEl?.classList.add("hidden");
  try {
    const { validateApiKey } = await import("/lib/ocr-vision.js?v=08f6235e");
    await validateApiKey(key);  // 401 等なら throw
    _setOpenaiApiKey(key);
    _refreshOcrKeyStatus();
  } catch (e) {
    if (errEl) {
      errEl.textContent = (i18n_t("app.settings.ocr_err_validate") || "検証失敗") + ": " + (e?.message ?? String(e));
      errEl.classList.remove("hidden");
    }
  } finally {
    if (saveBtn) saveBtn.disabled = false;
  }
});

document.getElementById("ocr-key-clear")?.addEventListener("click", () => {
  if (!_getOpenaiApiKey()) return;
  if (!confirm(i18n_t("app.settings.ocr_clear_confirm") || "OpenAI API キーを削除しますか？ OCR 機能が無効になります。")) return;
  _clearOpenaiApiKey();
  _refreshOcrKeyStatus();
});

// ---- Records modal の OCR ボタン ----
//
// 初回のみ confirm dialog を出す。OK なら以降この session 中は出さない (sessionStorage)。
function _ocrFirstUseConfirmed() {
  try { return sessionStorage.getItem("arpass.ocr.confirmed") === "1"; }
  catch { return false; }
}
function _markOcrFirstUseConfirmed() {
  try { sessionStorage.setItem("arpass.ocr.confirmed", "1"); }
  catch {}
}

document.getElementById("records-ocr-btn")?.addEventListener("click", async () => {
  const btn = document.getElementById("records-ocr-btn");
  const progress = document.getElementById("records-ocr-progress");
  const statusEl = document.getElementById("records-ocr-status");
  const resultEl = document.getElementById("records-ocr-result");
  if (!btn || _ocrBlockedByStorefront()) return;

  // Phase 7.0r-10: image または PDF に対応
  const isOcrSupported = _recordsPickedFile && (
    _recordsPickedFile.type.startsWith("image/") ||
    _recordsPickedFile.type === "application/pdf"
  );
  if (!isOcrSupported) {
    showRecordsModalError(i18n_t("app.records.ocr_image_only") || "OCR は画像 / PDF ファイルのみ対応です");
    return;
  }

  const apiKey = _getOpenaiApiKey();
  if (!apiKey) {
    showRecordsModalError(i18n_t("app.records.ocr_no_key") || "API キーが未設定です。設定 (⚙️) から登録してください。");
    return;
  }

  // 初回の confirmation (画像が OpenAI に送信される件)
  if (!_ocrFirstUseConfirmed()) {
    const ok = confirm(
      i18n_t("app.records.ocr_first_use_confirm")
      || "この画像は OpenAI (api.openai.com) に直接送信されます。Arpass server は経由しません。\n\nOpenAI のプライバシーポリシーが適用されます。続行しますか？"
    );
    if (!ok) return;
    _markOcrFirstUseConfirmed();
  }

  btn.disabled = true;
  progress?.classList.remove("hidden");
  resultEl?.classList.add("hidden");
  if (statusEl) statusEl.textContent = i18n_t("app.records.ocr_uploading") || "画像を送信中…";

  try {
    const { runVisionOcr } = await import("/lib/ocr-vision.js?v=08f6235e");
    const { suggested } = await runVisionOcr(_recordsPickedFile, apiKey, {
      // Phase 7.0r-5: UI ロケールを渡して description/tags の言語を固定
      // (受取書側の言語に依存させると英語混じりになる問題を解消)
      uiLang: i18n_getLang(),
      onProgress: (stage) => {
        if (!statusEl) return;
        const map = {
          pdf_loading:   i18n_t("app.records.ocr_pdf_loading")   || "PDF を読込中…",
          pdf_rendering: i18n_t("app.records.ocr_pdf_rendering") || "PDF をレンダリング中…",
          pdf_encoding:  i18n_t("app.records.ocr_pdf_encoding")  || "PDF を画像に変換中…",
          uploading:     i18n_t("app.records.ocr_uploading")     || "画像を送信中…",
          analyzing:     i18n_t("app.records.ocr_analyzing")     || "OCR 解析中…",
          parsing:       i18n_t("app.records.ocr_parsing")       || "結果を解析中…",
        };
        statusEl.textContent = map[stage] || stage;
      },
    });

    // 抽出結果を fields に適用 (OCR が値を返したら常に上書き)。
    // 注: '空 field のみ上書き' だと、modal 開いた時のデフォルト値 (date=今日)
    //     や user pre-fill が OCR 結果より優先されてしまうバグがあった。
    //     OCR ボタン click は明示的 user 操作なので、結果は常に上書きで OK。
    //     誤読は records-ocr-result の '読取完了 — 内容を確認/編集してください'
    //     表示で review を促す設計。
    const sug = suggested || {};
    let filled = 0;
    if (sug.date) {
      const dateEl = document.getElementById("records-m-date");
      if (dateEl) { dateEl.value = sug.date; filled++; }
    }
    if (sug.amount != null) {
      const amtEl = document.getElementById("records-m-amount");
      if (amtEl) { amtEl.value = String(sug.amount); filled++; }
    }
    if (sug.currency) {
      const curEl = document.getElementById("records-m-currency");
      if (curEl && [...curEl.options].some(o => o.value === sug.currency)) {
        curEl.value = sug.currency; filled++;
      }
    }
    if (sug.counterparty) {
      const cpEl = document.getElementById("records-m-counterparty");
      if (cpEl) { cpEl.value = sug.counterparty; filled++; }
    }
    if (sug.title) {
      const titleEl = document.getElementById("records-m-title");
      if (titleEl) { titleEl.value = sug.title; filled++; }
    }
    if (sug.type) {
      const typeEl = document.getElementById("records-m-type");
      if (typeEl && [...typeEl.options].some(o => o.value === sug.type)) {
        typeEl.value = sug.type; filled++;
      }
    }
    if (sug.description) {
      const descEl = document.getElementById("records-m-description");
      if (descEl) { descEl.value = sug.description; filled++; }
    }
    if (Array.isArray(sug.tags) && sug.tags.length > 0) {
      const tagsEl = document.getElementById("records-m-tags");
      if (tagsEl) { tagsEl.value = sug.tags.join(", "); filled++; }
    }

    progress?.classList.add("hidden");
    if (resultEl) {
      resultEl.textContent =
        (i18n_t("app.records.ocr_done") || "読取完了 — 内容を確認/編集してください")
        + ` (${filled} ${i18n_t("app.records.ocr_filled_count") || "fields"})`;
      resultEl.classList.remove("hidden");
    }
    btn.disabled = false;
  } catch (e) {
    console.error("OCR failed:", e);
    progress?.classList.add("hidden");
    btn.disabled = false;
    showRecordsModalError(
      (i18n_t("app.records.ocr_error") || "OCR 失敗") + ": " + (e?.message ?? String(e))
    );
  }
});


// =====================================================================
// Phase 7.0r-9: Records CSV export (text データのダウンロード)
// =====================================================================
//
// ユーザー要望: '画像やファイルのダウンロードは、実はいざという時だけで、
// 日付、取引先、金額、備考等、テキストで管理しているデータのダウンロードが
// 一番使われそうです。'
//
// 仕様:
//   - getCurrentRecords (corrections override + tombstones 除外) ベース
//   - UTF-8 BOM 付き → Excel で日本語が文字化けしない
//   - 改行・カンマ・引用符を含むセルは "..." で囲み、内側の " は "" にエスケープ
//   - tags は ;セミコロン区切り (CSV カンマと衝突回避)
//   - filename: arpass-records-YYYY-MM-DD.csv

function _csvEscape(value) {
  if (value == null) return "";
  const s = String(value);
  // RFC 4180: 改行 / , / " を含めば quote 必須、内側の " は "" に
  if (/[",\n\r]/.test(s)) {
    return `"${s.replace(/"/g, '""')}"`;
  }
  return s;
}

function _buildRecordsCsv(records) {
  const headers = [
    "id", "type", "date",
    "counterparty", "title",
    "amount", "currency",
    "description", "tags",
    "createdAt", "version",
    "txId", "onChainBytes", "consumedUsdMicro", "sha256",
    "arweave_url",
    "archived",                 // 2026-11-19: アーカイブした記録なら "yes"
  ];
  const lines = [headers.map(_csvEscape).join(",")];
  for (const r of records) {
    const att = r.attachments?.[0] ?? {};
    const tags = Array.isArray(r.tags) ? r.tags.join(";") : "";
    const row = [
      r.id ?? "",
      r.type ?? "",
      r.date ?? "",
      r.counterparty ?? "",
      r.title ?? "",
      typeof r.amount === "number" ? String(r.amount) : "",
      r.currency ?? "",
      r.description ?? "",
      tags,
      r.createdAt ?? "",
      r.version ?? 1,
      att.txId ?? "",
      att.onChainBytes ?? "",
      att.consumedUsdMicro ?? "",
      att.sha256 ?? "",
      att.txId ? `https://viewblock.io/arweave/tx/${att.txId}` : "",
      r.archivedIn ? "yes" : "",
    ];
    lines.push(row.map(_csvEscape).join(","));
  }
  return lines.join("\r\n") + "\r\n";  // CRLF (Excel friendly)
}

async function _exportRecordsCsv() {
  if (!state.vault) return;
  // 2026-11-19: アーカイブした記録も書き出す。 先に全部読み込み、 読めないアーカイブがあれば確かめる。
  const csvBtn = document.getElementById("records-csv-btn");
  let arch = null;
  try {
    if (csvBtn) csvBtn.disabled = true;
    arch = await loadArchivedRecordsUI({ retry: true });
  } catch (e) {
    console.warn("[archive] load for CSV failed:", e?.message || e);
  } finally {
    if (csvBtn) csvBtn.disabled = false;
  }
  if (arch && arch.loadedNow > 0) renderRecordsList();
  if (arch && arch.failed > 0 && !confirm(i18n_t("app.records.archive_csv_partial", { failed: arch.failed }))) return;
  const records = getCurrentRecords(state.vault);
  if (records.length === 0) {
    alert(i18n_t("app.records.csv_empty") || "出力する records がありません");
    return;
  }
  // 日付 desc で sort して見やすく
  const sorted = [...records].sort((a, b) => (b.date ?? "").localeCompare(a.date ?? ""));
  const csv = _buildRecordsCsv(sorted);
  // UTF-8 BOM (﻿) を先頭に付加 → Excel for Windows で日本語が正しく開く
  const bom = "﻿";
  const blob = new Blob([bom + csv], { type: "text/csv;charset=utf-8" });
  const today = new Date().toISOString().slice(0, 10);
  // iOS 殻でも保存できるよう共通ヘルパー経由 (共有シート / download を自動振分)
  arpassSaveBlob(blob, `arpass-files-${today}.csv`);
}

document.getElementById("records-csv-btn")?.addEventListener("click", () => {
  _exportRecordsCsv().catch((e) => console.error("[records] CSV export failed:", e));
});


// Phase 7.1-G: 招待 URL を持って来た時は signup 画面に banner を出す
if (typeof _renderInviteBanner === "function") {
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", _renderInviteBanner);
  } else {
    _renderInviteBanner();
  }
}

/**
 * Phase 7.2-B v2.2: unlock 直後に呼ぶ。 k1Pending mode なら admin の K1 配布を取りに行き、
 * 取れたら自動 transition (= 実 K1 で再暗号化 + saveVault)、 取れなければ pending 継続。
 */
async function _maybeTransitionFromK1Pending() {
  try {
    const r = await tryTransitionFromPending();
    if (r.transitioned) {
      try { toast(`✅ Admin から K1 を受け取りました (v${r.k1Version})`, "ok", 5000); } catch {}
      console.log("[k1-transition]", r);
    } else if (r.reason === "k1_pending") {
      try { toast("ℹ️ Admin の K1 配布待ちです", "info", 6000); } catch {}
    } else if (r.reason !== "not_pending") {
      console.log("[k1-transition] skipped:", r.reason);
    }
  } catch (e) {
    console.warn("[k1-transition] error:", e?.message);
  }
}
if (typeof window !== "undefined") {
  window._maybeTransitionFromK1Pending = _maybeTransitionFromK1Pending;
  // Phase 7.2-B v2.2: openSession の auto-transition から通知を受け取って toast 表示
  window.addEventListener("arpass:k1-transitioned", (ev) => {
    const v = ev.detail?.k1Version ?? "?";
    try { toast(`✅ Admin から K1 を受け取りました (v${v})`, "ok", 5000); } catch {}
  });
  window.addEventListener("arpass:k1-pending-still", (ev) => {
    const reason = ev.detail?.reason ?? "unknown";
    if (reason === "k1_pending") {
      try { toast("ℹ️ Admin の K1 配布待ちです", "info", 6000); } catch {}
    }
  });
}

/**
 * Phase 7.2-B v2.5: vault tab top の K1 migration banner を render する。
 * vault 表示時に呼ぶ。 N=0 なら hidden。
 */
function _renderK1MigrationBanner() {
  const banner = document.getElementById("k1-migration-banner");
  const countEl = document.getElementById("k1-migration-count");
  if (!banner || !countEl) return;
  let count = 0;
  try { count = countRecordsNeedingK1Migration(); } catch {}
  if (count > 0) {
    countEl.textContent = String(count);
    banner.classList.remove("hidden");
  } else {
    banner.classList.add("hidden");
  }
}

async function _onK1MigrateClick() {
  const btn = document.getElementById("k1-migrate-btn");
  const resEl = document.getElementById("k1-migrate-result");
  if (!btn) return;
  // 再暗号化はドライブ全体をその場で書き込む (書き込み待ちの変更も入る) ので、待ちがあれば先に確かめる
  if (!(await confirmWriteWithPending("app.write_confirm.what_admin_keys"))) return;
  resEl?.classList.add("hidden");
  btn.disabled = true;
  btn.textContent = "再暗号化中…";
  try {
    const r = await migrateAllRecordsToCurrentK1();
    markVaultWritten(state.vault);
    if (resEl) {
      resEl.classList.remove("hidden");
      let msg = `✅ ${r.migrated}/${r.total} 件を最新 K1 で再暗号化しました`;
      if (r.skipped > 0) msg += ` (失敗 ${r.skipped} 件 — admin に過去 K1 再配布依頼が必要かも)`;
      resEl.textContent = msg;
    }
    _auditPushEvent({
      action: "records-k1-migrated",
      details: { migrated: r.migrated, total: r.total, skipped: r.skipped }
    }).catch(() => {});
    _renderK1MigrationBanner();
  } catch (e) {
    console.error("[k1-migrate]", e);
    if (resEl) {
      resEl.classList.remove("hidden");
      resEl.style.background = "#FEF2F2";
      resEl.style.borderLeftColor = "#DC2626";
      resEl.textContent = "❌ " + (e?.code === "archive_transient" ? i18n_t("app.records.archive_transient") : (e?.message || e));
    }
    btn.disabled = false;
    btn.textContent = "📦 再暗号化";
  }
}
// expose + bind
if (typeof window !== "undefined") {
  window._renderK1MigrationBanner = _renderK1MigrationBanner;
  // Phase 7.2-B v2.5 hotfix: admin K1 セクションの手動リフレッシュ用 (= UI stuck 時の救済)
  window._renderAdminK1Section = _renderAdminK1Section;
  // banner button のクリックは idempotent bind
  const tryBind = () => {
    const b = document.getElementById("k1-migrate-btn");
    if (b && !b.dataset.bound) {
      b.dataset.bound = "1";
      b.addEventListener("click", () => _onK1MigrateClick().catch(console.error));
    }
  };
  // app boot 時 + showView vault 時に bind
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", tryBind);
  } else {
    tryBind();
  }
  // showView('vault') 後にも呼ばれるよう、 グローバル expose
  window._tryBindK1MigrateBtn = tryBind;
}



// ============================================================================
// Phase 7.5: PWA Share Target — Service Worker でインターセプトした共有データを
//   pull して、 vault unlock 後にエントリ追加モーダルに prefill する。
//   ネットワーク側に URL/title は出ない (SW が /share-target/pull で in-memory
//   応答するため)。 ZK 設計維持。
// ============================================================================

let _pendingShareData = null;  // { url, title, text } or null

// URL から hostname を抽出 (= サイト名 default 候補)。 純粋 client 計算、 ZK OK。
function _hostnameFromUrl(urlStr) {
  if (!urlStr || typeof urlStr !== "string") return "";
  try {
    const u = new URL(urlStr);
    return (u.hostname || "").replace(/^www\./, "");
  } catch { return ""; }
}

// SW から共有データを取り出す。 SW が active でなければ null。
async function _pullShareData() {
  try {
    const r = await fetch("/share-target/pull", { method: "GET", cache: "no-store" });
    if (!r.ok) return null;
    const data = await r.json();
    return data || null;
  } catch (e) {
    console.warn("[share-target] pull failed:", e?.message);
    return null;
  }
}

// vault unlock 後に共有データがあれば Add Entry modal に prefill して開く
async function _maybeApplyShareData() {
  if (!_pendingShareData) return;
  const sd = _pendingShareData;
  _pendingShareData = null;  // 1 回限り

  if (state?.readOnly) {
    toast(i18n_t("app.toast.readonly_drive") || "現在 read-only モードのため追加できません", "err");
    return;
  }

  // URL から site name を組み立て (title > hostname > 空)
  const siteFromTitle = (sd.title || "").trim().slice(0, 256);
  const siteFromUrl = _hostnameFromUrl(sd.url);
  const siteName = siteFromTitle || siteFromUrl || "";
  const urlValue = (sd.url || "").trim().slice(0, 2048);

  // Add Entry modal を開いて prefill
  try {
    openModal(null);
    setTimeout(() => {
      const siteEl = document.getElementById("m-site");
      const urlEl  = document.getElementById("m-url");
      if (siteEl && !siteEl.value) siteEl.value = siteName;
      if (urlEl && !urlEl.value) urlEl.value = urlValue;
      // user フォーカスは password へ (= 次に user 入力すべき欄)
      document.getElementById("m-user")?.focus();
    }, 50);
  } catch (e) {
    console.warn("[share-target] apply share data failed:", e?.message);
  }
}

// Boot 時の share data チェック。 URL に ?shared=1 が付いていれば SW から pull
async function _checkShareDataOnBoot() {
  try {
    const params = new URLSearchParams(location.search);
    if (params.get("shared") !== "1") return;

    // ?shared=1 を URL から削除 (= reload で再 prefill しない)
    params.delete("shared");
    const newSearch = params.toString();
    history.replaceState(null, "", location.pathname + (newSearch ? "?" + newSearch : ""));

    _pendingShareData = await _pullShareData();
    if (_pendingShareData) {
      console.log("[share-target] received share:", {
        hasUrl: !!_pendingShareData.url,
        hasTitle: !!_pendingShareData.title,
      });
      // unlock 済みなら即適用。 未 unlock なら _pendingShareData は保持され、
      //   showView("vault") が呼ばれたタイミングで _maybeApplyShareData が走る
      if (_session?.vault) {
        _maybeApplyShareData();
      }
    }
  } catch (e) {
    console.warn("[share-target] boot check failed:", e?.message);
  }
}

// vault unlock 時 (= showView("vault") の後) にも share data 適用を試みる
if (typeof window !== "undefined") {
  window._maybeApplyShareData = _maybeApplyShareData;
}

if (document.readyState === "loading") {
  document.addEventListener("DOMContentLoaded", _checkShareDataOnBoot);
} else {
  _checkShareDataOnBoot();
}


// ============================================================================
// Phase 7.5b: クリップボードから URL を貼り付け (iOS Safari + Android 両対応)
//   iOS Safari は Share Target API 非対応のため、 clipboard を読む手段でカバー。
//   user gesture (= ボタン押下) 内で navigator.clipboard.readText() を呼ぶ必要あり。
//   ZK 維持: clipboard 内容はクライアント側のみ、 ネットワークに出さない。
// ============================================================================

// 一般的な TLD (= scheme なし URL の判定用)。 完全網羅ではなく、 typo / 普通の単語との
//   衝突 (e.g. "dr. smith.") を防ぐためのホワイトリスト。 amazon.co.jp などの二段 TLD
//   も .co\.jp \| .com\.au \| .gov\.uk... 等を別途 array で列挙する。
const _COMMON_TLDS = new Set([
  "com","net","org","io","co","ai","app","dev","biz","info","me","tv",
  "us","uk","jp","cn","kr","tw","hk","de","fr","it","es","ru","br","in","au","ca","nz","sg",
  "edu","gov","mil","xyz","tech","store","shop","blog","news","online","cloud","page","site"
]);

// 二段 TLD (e.g. co.jp, com.au)。 _COMMON_TLDS の中身と組み合わせる。
const _SECOND_TLDS = new Set([
  "co.jp","ne.jp","or.jp","ac.jp","go.jp","ed.jp",
  "co.uk","ac.uk","gov.uk","org.uk","ltd.uk",
  "com.au","com.br","com.cn","com.tw","com.hk","co.kr","co.nz","co.in"
]);

function _looksLikeDomain(token) {
  // "a.b" or "a.b.c" 形式、 各 label は ASCII 英数 + ハイフン (国際化ドメインは扱わない)
  if (!/^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/.test(token)) return false;
  const parts = token.toLowerCase().split(".");
  // 2 段 TLD (co.jp 等) も判定
  if (parts.length >= 3) {
    const tail2 = parts.slice(-2).join(".");
    if (_SECOND_TLDS.has(tail2)) return true;
  }
  const last = parts[parts.length - 1];
  return _COMMON_TLDS.has(last);
}

function _extractUrlFromText(text) {
  if (!text || typeof text !== "string") return "";
  // 1) https?://...
  const m = text.match(/https?:\/\/[^\s]+/i);
  if (m) return m[0].slice(0, 2048);
  // 2) www.... → https:// を補う
  const m2 = text.match(/(?:^|\s)(www\.[^\s]+)/i);
  if (m2) return ("https://" + m2[1]).slice(0, 2048);
  // 3) scheme なしの bare domain (= amazon.co.jp/dp/...) を TLD ホワイトリストで判定
  //    全体トークン (whitespace 区切り) で domain 形式のもの 1 つを拾う
  const tokens = text.split(/[\s\u3000]+/);
  for (const t of tokens) {
    if (!t) continue;
    // path 切り出し
    const slashIdx = t.indexOf("/");
    const domainPart = slashIdx >= 0 ? t.slice(0, slashIdx) : t;
    if (_looksLikeDomain(domainPart)) {
      return ("https://" + t).slice(0, 2048);
    }
  }
  return "";
}

async function _pasteUrlFromClipboard() {
  if (!navigator?.clipboard?.readText) {
    toast(i18n_t("app.toast.clipboard_unsupported") || "このブラウザは Clipboard API 非対応", "err");
    return;
  }
  if (state?.readOnly) {
    toast(i18n_t("app.toast.readonly_drive") || "read-only モードでは追加できません", "err");
    return;
  }
  let text = "";
  try {
    text = await navigator.clipboard.readText();
  } catch (e) {
    // iOS: 許可されなかった or 何もコピーされていない
    toast(i18n_t("app.toast.clipboard_no_url") || "クリップボードに URL が見つかりません", "err");
    return;
  }
  const url = _extractUrlFromText(text);
  if (!url) {
    // 受信したテキストの冒頭を toast に含めて、 何が来たのか可視化 (Universal
    //   Clipboard 経由で Mac の clipboard が来た場合に状況把握できる)。
    const preview = (text || "").replace(/\s+/g, " ").trim().slice(0, 60);
    const msg = preview
      ? `${i18n_t("app.toast.clipboard_no_url") || "クリップボードに URL が見つかりません"} (\"${preview}${(text||"").length > 60 ? "…" : ""}\")`
      : (i18n_t("app.toast.clipboard_no_url") || "クリップボードに URL が見つかりません");
    toast(msg, "err", 6000);
    return;
  }
  // Add Entry modal を開いて prefill (Share Target と同じ流れ)
  try {
    openModal(null);
    setTimeout(() => {
      const siteEl = document.getElementById("m-site");
      const urlEl  = document.getElementById("m-url");
      const hostname = _hostnameFromUrl(url);
      if (siteEl && !siteEl.value) siteEl.value = hostname || "";
      if (urlEl && !urlEl.value) urlEl.value = url;
      document.getElementById("m-user")?.focus();
    }, 50);
  } catch (e) {
    console.warn("[paste-url] open modal failed:", e?.message);
  }
}

document.getElementById("paste-url-btn")?.addEventListener("click", () => {
  _pasteUrlFromClipboard().catch(e => console.warn("[paste-url] error:", e?.message));
});

// ── arpass ブラウザ拡張ブリッジ (Phase3 Z: デスクトップ拡張 ⇄ 本体 web) ──────────
//   拡張の content script が arpass.io タブ内で window.postMessage({__arpass:"req",...})
//   を送り、解錠済みセッションが応答する。ロック中は {locked:true}。
//   受理は「同一オリジン かつ ev.source===window」のみ → 他サイト/iframe 親からは到達不可。
//   通常利用では何も起きない (タグ付き要求が来た時だけ反応)。
(function initArpassExtBridge() {
  if (typeof window === "undefined" || window.__arpassExtBridgeInit) return;
  window.__arpassExtBridgeInit = true;
  const hostOf = (s) => { try { return new URL(String(s).includes("://") ? s : "https://" + s).host.toLowerCase(); } catch { return ""; } };
  const matchHost = (e, host) => {
    if (!host) return false;
    const cands = [e.url, e.site].map(hostOf).filter(Boolean);
    return cands.some((h) => h === host || host.endsWith("." + h) || h.endsWith("." + host));
  };
  window.addEventListener("message", async (ev) => {
    if (ev.source !== window || ev.origin !== location.origin) return;
    const d = ev.data;
    if (!d || d.__arpass !== "req" || !d.reqId) return;
    const reply = (p) => window.postMessage(Object.assign({ __arpass: "res", reqId: d.reqId }, p), location.origin);
    try {
      if (!state.vault) { reply({ locked: true }); return; }
      if (d.action === "status") { reply({ ok: true, unlocked: true }); return; }
      if (d.action === "getCredentials") {
        // 一覧は pw を含めない (平文パスワードを拡張側に滞留させない)。pw は getPassword で都度取得。
        const host = String(d.host || "").toLowerCase();
        const entries = (state.vault.entries || [])
          .filter((e) => matchHost(e, host))
          .map((e) => ({ id: e.id, user: e.user || "", site: e.site || "", url: e.url || "" }));
        reply({ ok: true, entries });
        return;
      }
      if (d.action === "getPassword") {
        // 選択された1件の pw のみ返す (just-in-time)。
        const id = d.payload && d.payload.id;
        const e = (state.vault.entries || []).find((x) => x.id === id);
        reply({ ok: !!e, pw: e ? (e.pw || "") : "" });
        return;
      }
      if (d.action === "saveCredential") {
        const p = d.payload || {};
        const now = Date.now();
        const host = hostOf(p.url || "");
        const newId = newEntryId();
        let updated = false;
        // 最後に書き込んだ中身の写しと手元の vault の両方に当てるので、ID と時刻は外で決めておく
        const apply = (v) => {
          v.entries = v.entries || [];
          const idx = host ? v.entries.findIndex(
            (e) => (e.user || "") === (p.user || "") && hostOf(e.url || e.site || "") === host) : -1;
          if (idx >= 0) v.entries[idx] = { ...v.entries[idx], pw: p.pw || "", updatedAt: now };
          else v.entries.push({ id: newId, site: host, url: p.url || "", user: p.user || "", pw: p.pw || "", notes: "", createdAt: now, updatedAt: now });
          updated = idx >= 0;
        };
        // 拡張機能で「保存」を押したものなので確認画面は出さず、その 1 件だけをその場で書き込む。
        //   書き込み待ちのほかの変更は、確認しないまま一緒に書かず、待ちのまま残す
        await writeOnlyNow(apply);
        // 拡張からの保存でも本体 UI を最新化 (一覧再描画。保存バッジは save-debounce が更新する)
        try { renderList(); } catch (e) {}
        reply({ ok: true, updated });
        return;
      }
      reply({ error: "unknown action" });
    } catch (e) { reply({ error: String((e && e.message) || e) }); }
  });
  try { console.log("[arpass] ext bridge ready"); } catch {}
})();

// ── アイドル自動ロック (放置時に in-memory secret を破棄) ──────────────────────
//   一定時間 無操作で lockSession()+reload (手動ロックと同じ後処理)。操作で都度リセット。
//   解錠中のみ作動。拡張(Phase3)が掴む解錠タブを放置しても自動的にロックされる。
//   2026-11-13: 時間は時計の時刻 (Date.now) で測る。 前は setTimeout だけで、 iPhone アプリ (WKWebView) や Android の
//   Chrome では、 ページが裏に回って止まっている間はタイマーが進まない (進んでいても、 戻ったときの visibilitychange /
//   touchstart が先に来てタイマーを 10 分に数え直す)。 そのため 1 時間裏に置いても鍵が開いたままだった。
//   最後の操作の時刻を覚え、 タイマー・表に戻ったとき・操作のたびに、 その時刻から IDLE_MS 過ぎていればすぐロックする
//   (戻ってきたときの操作は、 放置の前の操作とは数えない)。 過ぎていなければ、 残りの時間で鳴らし直す。
//   この関数の中身は scripts/test-idle-lock.mjs がそのまま取り出して試すので、 外の名前は増やさないこと
//   (使ってよいのは window・document・state・getSaveStatus・flushSaveDebounce・clearSavePending・lockSession・location)。
(function initIdleAutoLock() {
  if (typeof window === "undefined" || window.__arpassIdleLockInit) return;
  window.__arpassIdleLockInit = true;
  const IDLE_MS = 10 * 60 * 1000; // 10 分
  let lastActivityAt = Date.now();
  let timer = null;
  let locking = false;
  async function lockNow() {
    if (!state.vault || locking) return; // 未解錠/既ロックなら何もしない (ロック中に重ねて呼ばない)
    if (window.__arpassHoldLock) return; // 2026-11-20: 口座の移し替え待ち (この画面の古い鍵が要る) の間はロックしない
    locking = true;
    // 2026-11: 書き込みは確認してからが原則だが、席を離れたまま自動ロックされるときだけは
    //   書き込んでからロックする (保存したつもりのパスワードを失わないため。八巻さん判断)。
    //   捨てたいときは、ロックボタンの「書き込まずにロック」かタブを閉じれば捨てられる。
    try {
      const st = (typeof getSaveStatus === "function") ? getSaveStatus() : null;
      if (st && (st.state === "dirty" || st.state === "saving")) { await flushSaveDebounce(); }
    } catch (_) {}
    try { clearSavePending(); } catch (_) {}
    try { lockSession(); } catch (_) {}
    try { console.log("[arpass] idle auto-lock"); } catch (_) {}
    try { location.reload(); } catch (_) {}
  }
  // 最後の操作からの時間。 時計が戻ったときは今を最後の操作とみなす (いつまでもロックしない、 を防ぐ)
  function idleFor() {
    const d = Date.now() - lastActivityAt;
    if (d < 0) { lastActivityAt = Date.now(); return 0; }
    return d;
  }
  function arm(ms) { if (timer) clearTimeout(timer); timer = setTimeout(onTimer, Math.max(0, ms)); }
  function onTimer() {
    timer = null;
    const left = IDLE_MS - idleFor();
    if (left > 0) { arm(left); return; }
    lockNow();
  }
  // 放置が長すぎたら、 すぐロックする
  function lockIfOverdue() {
    if (state.vault && idleFor() >= IDLE_MS) { lockNow(); return true; }
    return false;
  }
  function onActivity() {
    if (lockIfOverdue()) return;
    lastActivityAt = Date.now();
    if (!timer) arm(IDLE_MS);
  }
  // 表に戻った (裏の間に止まっていたタイマーの代わりに、 時計の時刻で確かめる)
  function onVisible() {
    if (document.hidden) return;
    if (lockIfOverdue()) return;
    arm(IDLE_MS - idleFor());
  }
  ["mousemove", "mousedown", "keydown", "scroll", "touchstart", "click"].forEach((ev) =>
    window.addEventListener(ev, onActivity, { passive: true, capture: true }));
  document.addEventListener("visibilitychange", onVisible);
  window.addEventListener("pageshow", onVisible);     // 戻る / 進むのキャッシュから戻ったとき
  window.addEventListener("focus", onVisible);
  document.addEventListener("resume", onVisible);     // Chrome がページを凍結から戻したとき
  arm(IDLE_MS);
})();
