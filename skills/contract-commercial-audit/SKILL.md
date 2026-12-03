---
name: contract-commercial-audit
description: Deterministic verification of quantities, exact Decimal amounts, ISO-4217 currencies, duplicate lines/quotes, and contractual constraints.
---

# Contract & Commercial Audit Skill

## Checks Enforced Deterministically
- **Quantities**: strictly positive, integer-enforced per SKU policy, within `[min_qty, max_qty]`.
- **Amounts & Arithmetic**: exact `Decimal` math (`qty * unit_price - discount == line_total`, `sum(lines) == subtotal`, `subtotal * tax_rate == tax_amount`, `subtotal + tax_amount == grand_total`), rejecting negative unit prices, negative discounts, or discounts exceeding gross line total.
- **Currencies**: ISO-4217 allowlist, quote currency must match contract currency, no mixed line-item currencies.
- **Duplicates**: rejects duplicate JSON keys, duplicate `line_id`, duplicate SKUs (when disallowed), and previously processed `quote_id`.
- **Contractual Constraints**: active contract status, vendor authorization, effective date window, expiration date, approved SKU catalog, unit price caps, budget ceiling, payment terms, Incoterms, and mandatory approvals above threshold.
