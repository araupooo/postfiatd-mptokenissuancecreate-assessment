# Postfiatd MPTokenIssuanceCreate Safety Assessment

Pinned upstream: postfiatorg/postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`. All file:line citations verified in a local checkout of that commit. Source: `src/xrpld/app/tx/detail/MPTokenIssuanceCreate.cpp` (183 lines) unless stated. Numeric bound constants are named in source (`maxTransferFee`, `maxMPTokenMetadataLength`, `maxMPTokenAmount`); harness bound values are modelled.

## Source inventory
- L28-L41 `checkExtraFeatures`: domain id requires PermissionedDomains AND SingleAssetVault features (L31-L34); mutable flags require DynamicMPT (L36-L38).
- L43-L48 `getFlagsMask`: `tfMPTokenIssuanceCreateMask`.
- L50-L97 `preflight`: mutable flags empty or outside mutable mask `temINVALID_FLAG` (L54-L57); transfer fee above max `temBAD_TRANSFER_FEE` (L59-L62), non-zero fee without can-transfer `temMALFORMED` (L64-L67); zero domain `temMALFORMED` (L70-L73), domain without require-auth `temMALFORMED` (L75-L77); metadata empty/oversized `temMALFORMED` (L80-L85); maximum amount zero or above 63-bit max `temMALFORMED` (L88-L95).
- L99-L160 `create`: missing account `tecINTERNAL` (L105-L107); prior balance below reserve for owner count + 1 `tecINSUFFICIENT_RESERVE` (L109-L112); issuance id from sequence + account (L114); owner-directory insert failure `tecDIR_FULL` (L119-L125); entry fields flags (universal stripped), issuer, outstanding 0, owner node, sequence, optional max amount/scale/fee/metadata/domain/mutable flags (L127-L153); insert (L154); owner count +1 (L157).
- L161-L181 `doApply`: forwards tx fields to `create`, maps result to tesSUCCESS or error.

## Findings
- F1 (medium): domain-bound issuance is necessarily require-auth — domain without require-auth is malformed.
- F2 (low): transfer fee requires transferability; fee alone cannot make a non-transferable token fee-bearing.
- F3 (low): mutable-flags and domain features are separately amendment-gated.
- F4 (info): outstanding amount starts at 0; reserve is checked against prior balance only when present.

## Claim-to-evidence index
- Feature gates: [source-derived] MPTokenIssuanceCreate.cpp#L28-L41; cases domain-needs-both-features, domain-features-ok, mutable-needs-dynamic, mutable-dynamic-ok, plain-create-features-ok.
- Preflight mutable/fee: [source-derived] MPTokenIssuanceCreate.cpp#L50-L67; cases mutable-flags-empty, mutable-flags-outside-mask, transfer-fee-too-high, transfer-fee-without-transferable, transfer-fee-ok. [modelled] numeric bound values.
- Preflight domain/metadata/max: [source-derived] MPTokenIssuanceCreate.cpp#L70-L95; cases zero-domain-id, domain-without-require-auth, domain-with-require-auth-ok, metadata-empty, metadata-oversized, max-amount-zero, max-amount-over-63bit, preflight-ok. [modelled] numeric bound values.
- Create reserve/dir/fields: [source-derived] MPTokenIssuanceCreate.cpp#L99-L160; cases create-missing-account, create-insufficient-reserve, create-dir-full, create-ok.
- Account deletion interaction: [source-derived] MPTokenIssuanceCreate.cpp#L105-L107; case account-deletion-account-gone. [unsupported] live deleted-account state.
- Resource exhaustion: [modelled] fee-bounded create count; cases resource-exhaustion-1000-creates, resource-exhaustion-fee-bound. [unsupported] live load test.
- Manifest integrity: [modelled] cases manifest-report.md, manifest-README.md, manifest-tamper-detected with full SHA-256 digests.

## Reproduction
`bash run_all.sh` verifies `evidence/SHA256SUMS` before regeneration, runs `harness/mptokenissuancecreate.py`, prints `harness=PASS`, regenerates and re-verifies the manifest. CI runs the same plus a tamper-abort job.
