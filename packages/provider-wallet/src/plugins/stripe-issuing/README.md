Part of [@agent-mapae/provider-wallet](../../../README.md).

# Stripe Issuing Plugin

[Stripe Issuing](https://stripe.com/issuing) enables programmatic virtual cards with per-card spending limits, merchant category controls, and real-time status updates ([Cards API Docs](https://docs.stripe.com/api/issuing/cards)).

## Required Environment Variables

- `MAPAE_WALLET_PROVIDER=stripe-issuing`
- `STRIPE_SECRET_KEY` — Stripe secret key (`sk_test_...` / `sk_live_...`)
- `STRIPE_CARDHOLDER_ID` — Pre-created Stripe Issuing cardholder ID (`ich_...`)
- `STRIPE_CURRENCY` *(optional, default `usd`)*
- `STRIPE_DEFAULT_LIMIT_CENTS` *(optional, default `10000`)*

## Vendor Behavior

- Uses `application/x-www-form-urlencoded` requests to `POST /v1/issuing/cards` and `POST /v1/issuing/cards/{id}`.
- `suspend()` transitions card status to `inactive`; `revoke()` transitions to `canceled` (terminal).
- Only non-secret fields (`cardId`, `last4`, `currency`, `limitCents`, `interval`) are persisted in `CapabilityBinding.metadata`.
