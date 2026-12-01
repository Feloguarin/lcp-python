# Copyright 2026 Legal Context Protocol Python Contributors
# Licensed under the Apache License, Version 2.0

"""Conformance tests for LCP discovery, schema validation, typed error codes, and crypto."""

from __future__ import annotations

import unittest

from lcp_python import (
    EntityIdentity,
    FixtureTransport,
    LCPDiscoveryClient,
    LCPError,
    LCPErrorCode,
    LocalMockLCPServer,
    TrustLevel,
    compare_atr_hashes,
    compute_atr_hash,
    compute_clause_id,
    create_acceptance_receipt,
    parse_legal_context,
    verify_acceptance_receipt,
    verify_atr_hash,
    verify_clause_id,
)


class TestLCPSchemaAndConformance(unittest.TestCase):
    """Verifies spec/legal-context.schema.json validation and typed LCPErrorCode outputs."""

    def test_minimal_level_1_document(self) -> None:
        doc = parse_legal_context({"terms": "https://example.test/terms/v1.md"})
        self.assertEqual(doc.terms, "https://example.test/terms/v1.md")
        self.assertEqual(doc.declared_trust_level, TrustLevel.L1_INFORMATIONAL)

    def test_typed_error_codes_for_invalid_schema(self) -> None:
        cases = [
            ({}, LCPErrorCode.MISSING_TERMS),
            ({"terms": "http://insecure.example.test/terms.md"}, LCPErrorCode.INVALID_TERMS_URL),
            ({"terms": "/relative/terms.md"}, LCPErrorCode.INVALID_TERMS_URL),
            (
                {"terms": "https://example.test/t.md", "atrHash": "not-a-hash"},
                LCPErrorCode.INVALID_ATR_HASH_FORMAT,
            ),
            (
                {"terms": "https://example.test/t.md", "acceptanceRequired": "yes"},
                LCPErrorCode.INVALID_ACCEPTANCE_REQUIRED,
            ),
            (
                {
                    "terms": "https://example.test/t.md",
                    "disputeResolution": {"clauseId": "0x1234"},
                },
                LCPErrorCode.INVALID_CLAUSE_ID_FORMAT,
            ),
            (
                {
                    "terms": "https://example.test/t.md",
                    "disputeResolution": {"source": "http://insecure.example.test/clause.txt"},
                },
                LCPErrorCode.INVALID_URL_SCHEME,
            ),
        ]
        for payload, expected_code in cases:
            with self.subTest(expected=expected_code):
                with self.assertRaises(LCPError) as ctx:
                    parse_legal_context(payload)
                self.assertEqual(ctx.exception.code, expected_code)

    def test_atr_hash_32_byte_case_insensitive_comparison(self) -> None:
        raw = b"# Terms of Service\nVersion 1.0\n"
        lower_hash = compute_atr_hash(raw)
        upper_hash = "0x" + lower_hash[2:].upper()
        self.assertTrue(lower_hash.startswith("0x") and len(lower_hash) == 66)
        self.assertTrue(compare_atr_hashes(lower_hash, upper_hash))
        self.assertTrue(verify_atr_hash(raw, upper_hash))
        self.assertFalse(verify_atr_hash(raw + b" ", lower_hash))

    def test_clause_id_computation_and_verification(self) -> None:
        clause = "Binding arbitration under AI Arbitration Rules in New York, USA."
        cid = compute_clause_id(clause)
        self.assertTrue(cid.startswith("sha256:0x") and len(cid) == len("sha256:0x") + 64)
        self.assertTrue(verify_clause_id(clause, cid))
        self.assertFalse(verify_clause_id(clause + " tampered", cid))

    def test_local_mock_http_server_discovery_and_cache_control(self) -> None:
        terms_bytes = (
            b"# Standalone Agent Terms\n\n"
            b"DISPUTE RESOLUTION: AI Arbitration Rules in New York, USA.\n"
        )
        clause_text = "DISPUTE RESOLUTION: AI Arbitration Rules in New York, USA."
        atr_hash = compute_atr_hash(terms_bytes)
        clause_id = compute_clause_id(clause_text)

        now = [1000.0]

        with LocalMockLCPServer(virtual_domain="api.merchant.test") as srv:
            terms_url = srv.register_path(
                "/terms/v1.md",
                terms_bytes,
                headers={"Content-Type": "text/markdown; charset=utf-8"},
            )
            clause_url = srv.register_path(
                "/clauses/ai-arbitration.txt",
                clause_text,
                headers={"Content-Type": "text/plain; charset=utf-8"},
            )
            srv.register_path(
                "/.well-known/legal-context.json",
                {
                    "terms": terms_url,
                    "termsFormat": "markdown",
                    "atrHash": atr_hash,
                    "acceptanceRequired": True,
                    "disputeResolution": {
                        "method": "AI Arbitration Rules",
                        "jurisdiction": "New York, USA",
                        "clauseId": clause_id,
                        "source": clause_url,
                    },
                },
                headers={"Cache-Control": "public, max-age=600"},
            )

            client = LCPDiscoveryClient(transport=srv.transport, clock=lambda: now[0])
            res1 = client.discover("api.merchant.test")
            self.assertEqual(res1.verified_trust_level, TrustLevel.L4_INTEGRATED)
            self.assertTrue(res1.atr_hash_verified)
            self.assertTrue(res1.clause_id_verified)
            self.assertFalse(res1.from_cache)

            now[0] += 300.0
            res2 = client.discover("api.merchant.test")
            self.assertTrue(res2.from_cache)

            now[0] += 400.0
            res3 = client.discover("api.merchant.test")
            self.assertFalse(res3.from_cache)

    def test_cache_control_over_24h_raises_typed_error(self) -> None:
        transport = FixtureTransport()
        terms = b"Terms v1"
        transport.register("https://stale.test/terms.md", terms)
        transport.register(
            "https://stale.test/.well-known/legal-context.json",
            {"terms": "https://stale.test/terms.md", "atrHash": compute_atr_hash(terms)},
            headers={"Cache-Control": "public, max-age=172800"},
        )
        client = LCPDiscoveryClient(transport=transport, strict_cache_headers=True)
        with self.assertRaises(LCPError) as ctx:
            client.discover("stale.test")
        self.assertEqual(ctx.exception.code, LCPErrorCode.CACHE_TTL_EXCEEDED)

    def test_html_webpage_rejected_as_non_standalone_terms(self) -> None:
        transport = FixtureTransport()
        transport.register(
            "https://web.test/terms",
            b"<!DOCTYPE html><html><body>Dynamic site</body></html>",
            headers={"Content-Type": "text/html"},
        )
        transport.register(
            "https://web.test/.well-known/legal-context.json",
            {"terms": "https://web.test/terms", "termsFormat": "markdown"},
        )
        client = LCPDiscoveryClient(transport=transport)
        with self.assertRaises(LCPError) as ctx:
            client.discover("web.test")
        self.assertEqual(ctx.exception.code, LCPErrorCode.TERMS_NOT_STANDALONE)

    def test_atr_hash_and_clause_id_mismatch_errors(self) -> None:
        transport = FixtureTransport()
        transport.register("https://bad.test/terms.md", b"Actual bytes")
        transport.register(
            "https://bad.test/.well-known/legal-context.json",
            {
                "terms": "https://bad.test/terms.md",
                "atrHash": compute_atr_hash(b"Different bytes"),
            },
        )
        client = LCPDiscoveryClient(transport=transport)
        with self.assertRaises(LCPError) as ctx:
            client.discover("bad.test")
        self.assertEqual(ctx.exception.code, LCPErrorCode.ATR_HASH_MISMATCH)

    def test_level_3_signed_acceptance_receipt_verification(self) -> None:
        buyer = EntityIdentity.generate("BuyerAgent")
        atr = compute_atr_hash(b"Binding Terms v1")
        receipt = create_acceptance_receipt(
            buyer_identity=buyer,
            domain="merchant.test",
            terms_url="https://merchant.test/terms.md",
            atr_hash=atr,
        )
        self.assertTrue(verify_acceptance_receipt(receipt, expected_atr_hash=atr))
        self.assertFalse(
            verify_acceptance_receipt(receipt, expected_atr_hash=compute_atr_hash(b"Tampered"))
        )


if __name__ == "__main__":
    unittest.main()
