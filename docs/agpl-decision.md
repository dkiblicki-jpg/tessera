# libsignal / AGPL decision memo — DRAFT DECISION REQUIRED

> **NOT LEGAL ADVICE.** This is an engineering/product decision memo. Counsel
> must provide a written opinion before any distribution. `DEV-009` remains
> OPEN until then.

## 1. Facts

- Android ships `org.signal:libsignal-android:0.86.5`.
- iOS links the Swift `libsignal` package / `LibSignalFfi` 0.110.0.
- The server has `@signalapp/libsignal-client` for test/vector coverage; no
  runtime server path currently imports it in `server/src`.
- The clients are distributed to beta testers; beta therefore triggers the
  distribution question. Internal-only use does not, but that is not beta.
- libsignal is licensed AGPL-3.0-only. AGPL obligations are triggered by
  distribution and, for covered modified network-facing works, network use.
- The product currently has no chosen project licence; the OpenAPI metadata
  says "UNLICENSED - pre-production, legal review required".

## 2. Options

| Option | What it means | Cost/risk | Timeline fit |
|---|---|---|---|
| A. Open-source clients under AGPL-3.0-only | Publish client source and corresponding source for the distributed work; include licence/notices; satisfy AGPL source-offer requirements | Requires a deliberate open-source decision; competitors may reuse; server/backend scope still needs review | Fastest if Product accepts open source |
| B. Commercial licence for libsignal | Negotiate a separate licence with the rights holder or a compatible vendor | Signal/libsignal has no advertised commercial licence; may be impossible or expensive; counsel must verify | Uncertain |
| C. Replace libsignal | Use another audited Signal-Protocol implementation or change protocol | Cryptographic and product risk; huge rewrite; must not roll own crypto; not beta-compatible | Not feasible for beta |
| D. No distribution | Internal builds only | No external beta; violates the goal of exercising real devices/providers | Does not meet beta |

## 3. Engineering assessment

- The project intentionally delegates all 1:1 Signal Protocol cryptography to
  libsignal. Replacing it is not compatible with the beta schedule and would
  require a new crypto review.
- Option A is the only practical path that preserves the current protocol and
  cryptographically audited implementation, **if** an open-source client is
  acceptable to Product.
- The server is a separate work; whether AGPL reaches it, and whether the
  clients' Corresponding Source must include server code or only the client
  work, must be answered by counsel. The repo currently contains both, which
  makes an accidental disclosure decision especially important.
- `@signalapp/libsignal-client` is currently a server dependency although only
  tests import it. Moving test-only usage out of production dependency scope
  should be reviewed with counsel; it does not resolve the client obligation.
- Third-party notices and SBOM must include libsignal and its licence. The
  Android/iOS SBOM generation must be reviewed for licence metadata.

## 4. Recommended decision path

1. Product/Legal choose open-source AGPL-compatible clients or a commercial
   licence. **This is a product decision, not an engineering default.**
2. If open source: add root/project licence, third-party notices, source
   offer/equivalence instructions, and confirm server/backend publication scope
   with counsel.
3. If commercial: obtain written terms before beta; verify whether a licence is
   obtainable at all.
4. Record the decision in `docs/deviations.md` (`DEV-009`) with owner, date,
   licence text, and distribution constraints.

## 5. Decision

- Status: **PENDING**
- Decision owner: Product + Legal
- Target: before first external distribution (currently `2027-01-31`)
- Blocked until decision: signed distribution builds, beta, store submission.

Do not mark `DEV-009` resolved without a written legal sign-off.
