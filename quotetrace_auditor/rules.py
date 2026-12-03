"""Deterministic commercial, financial, duplicity, and contractual audit rules."""

from __future__ import annotations

from datetime import date
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from .models import AuditFinding, Severity
from .security import SecurityBoundaryError, resolve_safe_path

ALLOWED_ISO4217_CURRENCIES: Set[str] = {
    "USD", "EUR", "GBP", "CAD", "CHF", "JPY", "AUD", "BRL", "MXN", "SEK", "NOK", "DKK", "SGD",
}

TWO_DP = Decimal("0.01")


def _to_decimal(value: Any, field_path: str, findings: List[AuditFinding], code: str = "INVALID_NUMBER") -> Optional[Decimal]:
    """Strictly convert JSON number/string to finite Decimal (rejects bools, NaN, Inf)."""
    if isinstance(value, bool) or value is None:
        findings.append(
            AuditFinding(
                code=code,
                category="financial",
                severity=Severity.BLOCKER,
                blocking=True,
                message=f"Expected finite numeric value at {field_path}, got {type(value).__name__}.",
                field_path=field_path,
                evidence={"value": repr(value)},
            )
        )
        return None
    if isinstance(value, (int, float, str)):
        try:
            dec = Decimal(str(value))
        except (InvalidOperation, ValueError):
            findings.append(
                AuditFinding(
                    code=code,
                    category="financial",
                    severity=Severity.BLOCKER,
                    blocking=True,
                    message=f"Unparseable numeric value at {field_path}: {value!r}.",
                    field_path=field_path,
                    evidence={"value": repr(value)},
                )
            )
            return None
        if not dec.is_finite():
            findings.append(
                AuditFinding(
                    code=code,
                    category="financial",
                    severity=Severity.BLOCKER,
                    blocking=True,
                    message=f"Non-finite numeric value forbidden at {field_path}: {value!r}.",
                    field_path=field_path,
                    evidence={"value": repr(value)},
                )
            )
            return None
        return dec
    findings.append(
        AuditFinding(
            code=code,
            category="financial",
            severity=Severity.BLOCKER,
            blocking=True,
            message=f"Invalid numeric type at {field_path}: {type(value).__name__}.",
            field_path=field_path,
        )
    )
    return None


def _q2(val: Decimal) -> Decimal:
    return val.quantize(TWO_DP, rounding=ROUND_HALF_UP)


def _parse_iso_date(val: Any, field_path: str, findings: List[AuditFinding]) -> Optional[date]:
    if not isinstance(val, str):
        findings.append(
            AuditFinding(
                code="CONTRACT_INVALID_DATE",
                category="contractual",
                severity=Severity.BLOCKER,
                blocking=True,
                message=f"Expected ISO YYYY-MM-DD date string at {field_path}.",
                field_path=field_path,
                evidence={"value": repr(val)},
            )
        )
        return None
    try:
        return date.fromisoformat(val)
    except ValueError:
        findings.append(
            AuditFinding(
                code="CONTRACT_INVALID_DATE",
                category="contractual",
                severity=Severity.BLOCKER,
                blocking=True,
                message=f"Malformed ISO date at {field_path}: {val!r}.",
                field_path=field_path,
                evidence={"value": val},
            )
        )
        return None


def evaluate_quote_against_contract(
    quote: Dict[str, Any],
    contract: Dict[str, Any],
    dossier_dir: Path,
    prior_quote_ids: Optional[Set[str]] = None,
    reference_date: Optional[date] = None,
) -> Tuple[List[AuditFinding], Dict[str, Any]]:
    """Run deterministic financial, quantity, currency, duplicity, boundary, and contract checks."""
    findings: List[AuditFinding] = []
    prior_ids = prior_quote_ids or set()

    if not isinstance(quote, dict):
        findings.append(
            AuditFinding(
                code="SCHEMA_QUOTE_INVALID",
                category="schema",
                severity=Severity.BLOCKER,
                blocking=True,
                message="quote.json must be a JSON object.",
                field_path="quote",
            )
        )
        return findings, {}

    if not isinstance(contract, dict):
        findings.append(
            AuditFinding(
                code="SCHEMA_CONTRACT_INVALID",
                category="schema",
                severity=Severity.BLOCKER,
                blocking=True,
                message="contract.json must be a JSON object.",
                field_path="contract",
            )
        )
        return findings, {}

    # 1. Duplicate Quote ID across historical registry
    quote_id = quote.get("quote_id")
    if not isinstance(quote_id, str) or not quote_id.strip():
        findings.append(
            AuditFinding(
                code="SCHEMA_MISSING_QUOTE_ID",
                category="schema",
                severity=Severity.BLOCKER,
                blocking=True,
                message="quote_id must be a non-empty string.",
                field_path="quote.quote_id",
            )
        )
    elif quote_id in prior_ids:
        findings.append(
            AuditFinding(
                code="DUPLICATE_QUOTE_ID",
                category="duplicity",
                severity=Severity.BLOCKER,
                blocking=True,
                message=f"Quote ID {quote_id!r} already exists in prior processed quotes registry.",
                field_path="quote.quote_id",
                evidence={"quote_id": quote_id},
            )
        )

    # 2. Contract status & vendor matching
    contract_status = contract.get("status")
    if contract_status != "ACTIVE":
        findings.append(
            AuditFinding(
                code="CONTRACT_NOT_ACTIVE",
                category="contractual",
                severity=Severity.BLOCKER,
                blocking=True,
                message=f"Contract status must be 'ACTIVE', found {contract_status!r}.",
                field_path="contract.status",
                evidence={"status": contract_status},
            )
        )

    q_contract_id = quote.get("contract_id")
    c_contract_id = contract.get("contract_id")
    if not q_contract_id or q_contract_id != c_contract_id:
        findings.append(
            AuditFinding(
                code="CONTRACT_ID_MISMATCH",
                category="contractual",
                severity=Severity.BLOCKER,
                blocking=True,
                message=f"Quote contract_id {q_contract_id!r} does not match contract {c_contract_id!r}.",
                field_path="quote.contract_id",
                evidence={"quote_contract_id": q_contract_id, "contract_id": c_contract_id},
            )
        )

    q_vendor = quote.get("vendor_id")
    c_vendor = contract.get("vendor_id")
    if not q_vendor or q_vendor != c_vendor:
        findings.append(
            AuditFinding(
                code="CONTRACT_UNAUTHORIZED_VENDOR",
                category="contractual",
                severity=Severity.BLOCKER,
                blocking=True,
                message=f"Quote vendor_id {q_vendor!r} is not authorized by contract vendor {c_vendor!r}.",
                field_path="quote.vendor_id",
                evidence={"quote_vendor_id": q_vendor, "authorized_vendor_id": c_vendor},
            )
        )

    # 3. Date validity & expiration checks
    eff_from = _parse_iso_date(contract.get("effective_from"), "contract.effective_from", findings)
    eff_to = _parse_iso_date(contract.get("effective_to"), "contract.effective_to", findings)
    issue_date = _parse_iso_date(quote.get("issue_date"), "quote.issue_date", findings)
    valid_until = _parse_iso_date(quote.get("valid_until"), "quote.valid_until", findings)

    if eff_from and eff_to and eff_from > eff_to:
        findings.append(
            AuditFinding(
                code="CONTRACT_INVALID_WINDOW",
                category="contractual",
                severity=Severity.BLOCKER,
                blocking=True,
                message="Contract effective_from is after effective_to.",
                field_path="contract.effective_from",
            )
        )
    if issue_date and eff_from and eff_to:
        if not (eff_from <= issue_date <= eff_to):
            findings.append(
                AuditFinding(
                    code="CONTRACT_QUOTE_OUTSIDE_TERM",
                    category="contractual",
                    severity=Severity.BLOCKER,
                    blocking=True,
                    message=(
                        f"Quote issue_date {issue_date.isoformat()} falls outside contract window "
                        f"[{eff_from.isoformat()}, {eff_to.isoformat()}]."
                    ),
                    field_path="quote.issue_date",
                    evidence={
                        "issue_date": issue_date.isoformat(),
                        "effective_from": eff_from.isoformat(),
                        "effective_to": eff_to.isoformat(),
                    },
                )
            )
    if issue_date and valid_until and valid_until < issue_date:
        findings.append(
            AuditFinding(
                code="CONTRACT_QUOTE_INVALID_EXPIRY",
                category="contractual",
                severity=Severity.BLOCKER,
                blocking=True,
                message="Quote valid_until is earlier than issue_date.",
                field_path="quote.valid_until",
            )
        )
    eval_date = reference_date
    if eval_date is None and isinstance(quote.get("audit_reference_date"), str):
        eval_date = _parse_iso_date(quote.get("audit_reference_date"), "quote.audit_reference_date", findings)
    if eval_date and valid_until and valid_until < eval_date:
        findings.append(
            AuditFinding(
                code="CONTRACT_QUOTE_EXPIRED",
                category="contractual",
                severity=Severity.BLOCKER,
                blocking=True,
                message=(
                    f"Quote expired on {valid_until.isoformat()} prior to audit reference date "
                    f"{eval_date.isoformat()}."
                ),
                field_path="quote.valid_until",
                evidence={
                    "valid_until": valid_until.isoformat(),
                    "audit_reference_date": eval_date.isoformat(),
                },
            )
        )

    # 4. Currency validation
    c_currency = contract.get("currency")
    q_currency = quote.get("currency")
    if not isinstance(c_currency, str) or c_currency not in ALLOWED_ISO4217_CURRENCIES:
        findings.append(
            AuditFinding(
                code="CURRENCY_UNSUPPORTED",
                category="currency",
                severity=Severity.BLOCKER,
                blocking=True,
                message=f"Unsupported or invalid contract currency: {c_currency!r}.",
                field_path="contract.currency",
            )
        )
    if not isinstance(q_currency, str) or q_currency not in ALLOWED_ISO4217_CURRENCIES:
        findings.append(
            AuditFinding(
                code="CURRENCY_UNSUPPORTED",
                category="currency",
                severity=Severity.BLOCKER,
                blocking=True,
                message=f"Unsupported or invalid quote currency: {q_currency!r}.",
                field_path="quote.currency",
            )
        )
    elif c_currency and q_currency != c_currency:
        findings.append(
            AuditFinding(
                code="CURRENCY_CONTRACT_MISMATCH",
                category="currency",
                severity=Severity.BLOCKER,
                blocking=True,
                message=f"Quote currency {q_currency!r} does not match contracted currency {c_currency!r}.",
                field_path="quote.currency",
                evidence={"quote_currency": q_currency, "contract_currency": c_currency},
            )
        )

    # 5. Payment terms & Incoterms
    allowed_payment_terms = contract.get("allowed_payment_terms", [])
    q_payment_terms = quote.get("payment_terms")
    if allowed_payment_terms and q_payment_terms not in allowed_payment_terms:
        findings.append(
            AuditFinding(
                code="CONTRACT_PROHIBITED_PAYMENT_TERMS",
                category="contractual",
                severity=Severity.BLOCKER,
                blocking=True,
                message=(
                    f"Payment terms {q_payment_terms!r} are not in contract allowed list "
                    f"{allowed_payment_terms!r}."
                ),
                field_path="quote.payment_terms",
                evidence={"payment_terms": q_payment_terms, "allowed": allowed_payment_terms},
            )
        )

    allowed_incoterms = contract.get("allowed_incoterms", [])
    q_incoterms = quote.get("incoterms")
    if allowed_incoterms and q_incoterms not in allowed_incoterms:
        findings.append(
            AuditFinding(
                code="CONTRACT_PROHIBITED_INCOTERMS",
                category="contractual",
                severity=Severity.BLOCKER,
                blocking=True,
                message=f"Incoterms {q_incoterms!r} not permitted by contract {allowed_incoterms!r}.",
                field_path="quote.incoterms",
                evidence={"incoterms": q_incoterms, "allowed": allowed_incoterms},
            )
        )

    # 6. Attachment path boundary checks inside quote.json
    attachments = quote.get("attachments", [])
    if isinstance(attachments, list):
        for idx, att in enumerate(attachments):
            att_path = att.get("path") if isinstance(att, dict) else att
            if not isinstance(att_path, str):
                findings.append(
                    AuditFinding(
                        code="ATTACHMENT_INVALID_REFERENCE",
                        category="security_boundary",
                        severity=Severity.BLOCKER,
                        blocking=True,
                        message=f"Attachment reference at quote.attachments[{idx}] must be a relative path string.",
                        field_path=f"quote.attachments[{idx}]",
                    )
                )
                continue
            try:
                resolve_safe_path(dossier_dir, att_path, must_exist=True)
            except SecurityBoundaryError as sec_exc:
                findings.append(
                    AuditFinding(
                        code=f"SECURITY_{sec_exc.code}",
                        category="security_boundary",
                        severity=Severity.BLOCKER,
                        blocking=True,
                        message=f"Attachment reference blocked by confinement boundary: {sec_exc.message}",
                        field_path=f"quote.attachments[{idx}]",
                        evidence=sec_exc.evidence,
                    )
                )

    # 7. Line-item validation (quantities, prices, discounts, currencies, duplicates, catalog caps)
    catalog_raw = contract.get("approved_catalog", {})
    catalog: Dict[str, Dict[str, Any]] = catalog_raw if isinstance(catalog_raw, dict) else {}
    allow_duplicate_skus = bool(contract.get("allow_duplicate_skus", False))

    lines = quote.get("line_items")
    if not isinstance(lines, list) or len(lines) == 0:
        findings.append(
            AuditFinding(
                code="FINANCIAL_EMPTY_LINE_ITEMS",
                category="financial",
                severity=Severity.BLOCKER,
                blocking=True,
                message="Quote must contain at least one line item.",
                field_path="quote.line_items",
            )
        )
        lines = []

    seen_line_ids: Set[str] = set()
    seen_skus: Set[str] = set()
    computed_subtotal = Decimal("0.00")

    for idx, line in enumerate(lines):
        prefix = f"quote.line_items[{idx}]"
        if not isinstance(line, dict):
            findings.append(
                AuditFinding(
                    code="SCHEMA_LINE_ITEM_INVALID",
                    category="schema",
                    severity=Severity.BLOCKER,
                    blocking=True,
                    message=f"Line item at {prefix} must be an object.",
                    field_path=prefix,
                )
            )
            continue

        line_id = line.get("line_id")
        if not isinstance(line_id, str) or not line_id.strip():
            findings.append(
                AuditFinding(
                    code="SCHEMA_MISSING_LINE_ID",
                    category="schema",
                    severity=Severity.BLOCKER,
                    blocking=True,
                    message=f"Missing line_id at {prefix}.",
                    field_path=f"{prefix}.line_id",
                )
            )
        elif line_id in seen_line_ids:
            findings.append(
                AuditFinding(
                    code="DUPLICATE_LINE_ID",
                    category="duplicity",
                    severity=Severity.BLOCKER,
                    blocking=True,
                    message=f"Duplicate line_id {line_id!r} detected at {prefix}.",
                    field_path=f"{prefix}.line_id",
                    evidence={"line_id": line_id},
                )
            )
        else:
            seen_line_ids.add(line_id)

        sku = line.get("sku")
        if not isinstance(sku, str) or not sku.strip():
            findings.append(
                AuditFinding(
                    code="SCHEMA_MISSING_SKU",
                    category="schema",
                    severity=Severity.BLOCKER,
                    blocking=True,
                    message=f"Missing SKU at {prefix}.",
                    field_path=f"{prefix}.sku",
                )
            )
            sku_rule = None
        else:
            if sku in seen_skus and not allow_duplicate_skus:
                findings.append(
                    AuditFinding(
                        code="DUPLICATE_SKU_IN_QUOTE",
                        category="duplicity",
                        severity=Severity.BLOCKER,
                        blocking=True,
                        message=f"Duplicate SKU {sku!r} detected in quote at {prefix} (contract forbids duplicate SKU lines).",
                        field_path=f"{prefix}.sku",
                        evidence={"sku": sku},
                    )
                )
            seen_skus.add(sku)

            sku_rule = catalog.get(sku)
            if sku_rule is None:
                findings.append(
                    AuditFinding(
                        code="CONTRACT_UNAUTHORIZED_SKU",
                        category="contractual",
                        severity=Severity.BLOCKER,
                        blocking=True,
                        message=f"SKU {sku!r} at {prefix} is not in the contract approved_catalog.",
                        field_path=f"{prefix}.sku",
                        evidence={"sku": sku},
                    )
                )

        # Line-level currency check
        line_currency = line.get("currency", q_currency)
        if not isinstance(line_currency, str) or line_currency not in ALLOWED_ISO4217_CURRENCIES:
            findings.append(
                AuditFinding(
                    code="CURRENCY_UNSUPPORTED",
                    category="currency",
                    severity=Severity.BLOCKER,
                    blocking=True,
                    message=f"Invalid line currency {line_currency!r} at {prefix}.",
                    field_path=f"{prefix}.currency",
                )
            )
        elif c_currency and line_currency != c_currency:
            findings.append(
                AuditFinding(
                    code="CURRENCY_MIXED_LINE",
                    category="currency",
                    severity=Severity.BLOCKER,
                    blocking=True,
                    message=(
                        f"Line currency {line_currency!r} at {prefix} differs from contract "
                        f"currency {c_currency!r}."
                    ),
                    field_path=f"{prefix}.currency",
                    evidence={"line_currency": line_currency, "contract_currency": c_currency},
                )
            )

        qty = _to_decimal(line.get("quantity"), f"{prefix}.quantity", findings, "QUANTITY_INVALID")
        unit_price = _to_decimal(line.get("unit_price"), f"{prefix}.unit_price", findings, "AMOUNT_INVALID")
        discount = _to_decimal(line.get("discount", 0), f"{prefix}.discount", findings, "AMOUNT_INVALID")
        claimed_line_total = _to_decimal(line.get("line_total"), f"{prefix}.line_total", findings, "AMOUNT_INVALID")

        if qty is not None:
            if qty <= Decimal("0"):
                findings.append(
                    AuditFinding(
                        code="QUANTITY_NON_POSITIVE",
                        category="quantity",
                        severity=Severity.BLOCKER,
                        blocking=True,
                        message=f"Quantity must be strictly positive at {prefix}, got {qty}.",
                        field_path=f"{prefix}.quantity",
                        evidence={"quantity": str(qty)},
                    )
                )
            if sku_rule:
                if sku_rule.get("integer_only", True) and qty != qty.to_integral_value():
                    findings.append(
                        AuditFinding(
                            code="QUANTITY_FRACTIONAL_FORBIDDEN",
                            category="quantity",
                            severity=Severity.BLOCKER,
                            blocking=True,
                            message=f"Fractional quantity {qty} is forbidden for integer-unit SKU {sku!r}.",
                            field_path=f"{prefix}.quantity",
                            evidence={"sku": sku, "quantity": str(qty)},
                        )
                    )
                min_qty = sku_rule.get("min_qty")
                max_qty = sku_rule.get("max_qty")
                if min_qty is not None and qty < Decimal(str(min_qty)):
                    findings.append(
                        AuditFinding(
                            code="QUANTITY_BELOW_MOQ",
                            category="quantity",
                            severity=Severity.BLOCKER,
                            blocking=True,
                            message=f"Quantity {qty} for SKU {sku!r} is below contract MOQ {min_qty}.",
                            field_path=f"{prefix}.quantity",
                            evidence={"quantity": str(qty), "min_qty": str(min_qty)},
                        )
                    )
                if max_qty is not None and qty > Decimal(str(max_qty)):
                    findings.append(
                        AuditFinding(
                            code="QUANTITY_EXCEEDS_CONTRACT_MAX",
                            category="quantity",
                            severity=Severity.BLOCKER,
                            blocking=True,
                            message=f"Quantity {qty} for SKU {sku!r} exceeds contract max_qty {max_qty}.",
                            field_path=f"{prefix}.quantity",
                            evidence={"quantity": str(qty), "max_qty": str(max_qty)},
                        )
                    )

        if unit_price is not None:
            if unit_price <= Decimal("0"):
                findings.append(
                    AuditFinding(
                        code="AMOUNT_NON_POSITIVE_UNIT_PRICE",
                        category="financial",
                        severity=Severity.BLOCKER,
                        blocking=True,
                        message=f"Unit price must be strictly positive at {prefix}, got {unit_price}.",
                        field_path=f"{prefix}.unit_price",
                        evidence={"unit_price": str(unit_price)},
                    )
                )
            if sku_rule and sku_rule.get("max_unit_price") is not None:
                cap = Decimal(str(sku_rule["max_unit_price"]))
                if unit_price > cap:
                    findings.append(
                        AuditFinding(
                            code="CONTRACT_UNIT_PRICE_EXCEEDED",
                            category="contractual",
                            severity=Severity.BLOCKER,
                            blocking=True,
                            message=(
                                f"Unit price {unit_price} for SKU {sku!r} exceeds contracted "
                                f"max_unit_price {cap}."
                            ),
                            field_path=f"{prefix}.unit_price",
                            evidence={"sku": sku, "unit_price": str(unit_price), "max_unit_price": str(cap)},
                        )
                    )

        if discount is not None and discount < Decimal("0"):
            findings.append(
                AuditFinding(
                    code="AMOUNT_NEGATIVE_DISCOUNT",
                    category="financial",
                    severity=Severity.BLOCKER,
                    blocking=True,
                    message=f"Negative discount {discount} forbidden at {prefix}.",
                    field_path=f"{prefix}.discount",
                )
            )

        if qty is not None and unit_price is not None and discount is not None:
            gross = _q2(qty * unit_price)
            if discount > gross:
                findings.append(
                    AuditFinding(
                        code="AMOUNT_DISCOUNT_EXCEEDS_GROSS",
                        category="financial",
                        severity=Severity.BLOCKER,
                        blocking=True,
                        message=f"Discount {discount} exceeds gross line amount {gross} at {prefix}.",
                        field_path=f"{prefix}.discount",
                        evidence={"gross": str(gross), "discount": str(discount)},
                    )
                )
            expected_line_total = _q2(gross - discount)
            computed_subtotal = _q2(computed_subtotal + expected_line_total)
            if claimed_line_total is not None and _q2(claimed_line_total) != expected_line_total:
                findings.append(
                    AuditFinding(
                        code="FINANCIAL_LINE_TOTAL_MISMATCH",
                        category="financial",
                        severity=Severity.BLOCKER,
                        blocking=True,
                        message=(
                            f"Line total mismatch at {prefix}: claimed {claimed_line_total}, "
                            f"expected {expected_line_total} (qty={qty} * unit_price={unit_price} - discount={discount})."
                        ),
                        field_path=f"{prefix}.line_total",
                        evidence={
                            "claimed_line_total": str(claimed_line_total),
                            "expected_line_total": str(expected_line_total),
                        },
                    )
                )

    # 8. Quote-level subtotal, tax, grand total, budget ceiling, and approvals
    claimed_subtotal = _to_decimal(quote.get("subtotal"), "quote.subtotal", findings, "AMOUNT_INVALID")
    tax_rate = _to_decimal(quote.get("tax_rate"), "quote.tax_rate", findings, "AMOUNT_INVALID")
    claimed_tax = _to_decimal(quote.get("tax_amount"), "quote.tax_amount", findings, "AMOUNT_INVALID")
    claimed_grand_total = _to_decimal(quote.get("grand_total"), "quote.grand_total", findings, "AMOUNT_INVALID")

    if claimed_subtotal is not None and _q2(claimed_subtotal) != computed_subtotal:
        findings.append(
            AuditFinding(
                code="FINANCIAL_SUBTOTAL_MISMATCH",
                category="financial",
                severity=Severity.BLOCKER,
                blocking=True,
                message=f"Quote subtotal mismatch: claimed {claimed_subtotal}, computed {computed_subtotal}.",
                field_path="quote.subtotal",
                evidence={
                    "claimed_subtotal": str(claimed_subtotal),
                    "computed_subtotal": str(computed_subtotal),
                },
            )
        )

    expected_tax: Optional[Decimal] = None
    if tax_rate is not None:
        if tax_rate < Decimal("0") or tax_rate > Decimal("1"):
            findings.append(
                AuditFinding(
                    code="FINANCIAL_INVALID_TAX_RATE",
                    category="financial",
                    severity=Severity.BLOCKER,
                    blocking=True,
                    message=f"Tax rate must be within [0, 1], got {tax_rate}.",
                    field_path="quote.tax_rate",
                )
            )
        else:
            contract_tax = contract.get("expected_tax_rate")
            if contract_tax is not None and Decimal(str(contract_tax)) != tax_rate:
                findings.append(
                    AuditFinding(
                        code="CONTRACT_TAX_RATE_MISMATCH",
                        category="contractual",
                        severity=Severity.BLOCKER,
                        blocking=True,
                        message=f"Quote tax_rate {tax_rate} does not match contracted rate {contract_tax}.",
                        field_path="quote.tax_rate",
                        evidence={"quote_tax_rate": str(tax_rate), "contract_tax_rate": str(contract_tax)},
                    )
                )
            expected_tax = _q2(computed_subtotal * tax_rate)
            if claimed_tax is not None and _q2(claimed_tax) != expected_tax:
                findings.append(
                    AuditFinding(
                        code="FINANCIAL_TAX_MISMATCH",
                        category="financial",
                        severity=Severity.BLOCKER,
                        blocking=True,
                        message=f"Tax amount mismatch: claimed {claimed_tax}, expected {expected_tax}.",
                        field_path="quote.tax_amount",
                        evidence={"claimed_tax": str(claimed_tax), "expected_tax": str(expected_tax)},
                    )
                )

    computed_grand_total = _q2(computed_subtotal + (expected_tax if expected_tax is not None else Decimal("0.00")))
    if claimed_grand_total is not None and _q2(claimed_grand_total) != computed_grand_total:
        findings.append(
            AuditFinding(
                code="FINANCIAL_GRAND_TOTAL_MISMATCH",
                category="financial",
                severity=Severity.BLOCKER,
                blocking=True,
                message=f"Grand total mismatch: claimed {claimed_grand_total}, computed {computed_grand_total}.",
                field_path="quote.grand_total",
                evidence={
                    "claimed_grand_total": str(claimed_grand_total),
                    "computed_grand_total": str(computed_grand_total),
                },
            )
        )

    budget_ceiling_raw = contract.get("budget_ceiling")
    if budget_ceiling_raw is not None:
        ceiling = Decimal(str(budget_ceiling_raw))
        effective_total = max(computed_grand_total, claimed_grand_total or Decimal("0.00"))
        if effective_total > ceiling:
            findings.append(
                AuditFinding(
                    code="CONTRACT_BUDGET_CEILING_EXCEEDED",
                    category="contractual",
                    severity=Severity.BLOCKER,
                    blocking=True,
                    message=f"Quote total {effective_total} exceeds contract budget_ceiling {ceiling}.",
                    field_path="quote.grand_total",
                    evidence={"effective_total": str(effective_total), "budget_ceiling": str(ceiling)},
                )
            )

    # Mandatory executive approval check above threshold
    approval_threshold_raw = contract.get("mandatory_approval_threshold")
    required_roles = contract.get("mandatory_approval_roles", [])
    if approval_threshold_raw is not None and required_roles:
        threshold = Decimal(str(approval_threshold_raw))
        effective_total = max(computed_grand_total, claimed_grand_total or Decimal("0.00"))
        if effective_total >= threshold:
            present_approvals = quote.get("approvals", [])
            approved_roles: Set[str] = set()
            if isinstance(present_approvals, list):
                for app in present_approvals:
                    if isinstance(app, dict) and app.get("status") == "APPROVED" and isinstance(app.get("role"), str):
                        approved_roles.add(app["role"])
            missing_roles = [r for r in required_roles if r not in approved_roles]
            if missing_roles:
                findings.append(
                    AuditFinding(
                        code="CONTRACT_MISSING_MANDATORY_APPROVAL",
                        category="contractual",
                        severity=Severity.BLOCKER,
                        blocking=True,
                        message=(
                            f"Quote total {effective_total} meets/exceeds approval threshold {threshold}, "
                            f"missing required approval roles: {missing_roles}."
                        ),
                        field_path="quote.approvals",
                        evidence={
                            "threshold": str(threshold),
                            "effective_total": str(effective_total),
                            "missing_roles": missing_roles,
                        },
                    )
                )

    metrics = {
        "quote_id": quote_id,
        "contract_id": c_contract_id,
        "currency": q_currency,
        "line_count": len(lines),
        "computed_subtotal": str(computed_subtotal),
        "computed_tax": str(expected_tax) if expected_tax is not None else None,
        "computed_grand_total": str(computed_grand_total),
    }
    return findings, metrics
