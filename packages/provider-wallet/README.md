# @agent-mapae/provider-wallet

Delegated payment & budget-control adapters for **agent-mapae** ([root README](../../README.md)).

## Capability Principles

- **Bounded autonomy**: Every agent wallet enforces explicit spending limits and category controls at the issuer layer rather than trusting prompt instructions.
- **No sensitive card data**: Card PAN, CVC, and issuer secret keys are never stored in `CapabilityBinding.metadata` or signed tokens.
- **Immediate freeze & cancel**: Suspending or revoking a Mapae freezes or permanently cancels the underlying payment instrument.

## Supported Plugins

| Plugin           | Summary                                                 | Docs                                                             |
| ---------------- | ------------------------------------------------------- | ---------------------------------------------------------------- |
| `stripe-issuing` | Stripe Issuing virtual card & spending-controls adapter | [plugins/stripe-issuing](./src/plugins/stripe-issuing/README.md) |
