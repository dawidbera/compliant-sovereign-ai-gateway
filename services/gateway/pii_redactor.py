"""Microsoft Presidio PII detection and masking for German and English prompts."""

import re
from collections import Counter
from typing import Any

from presidio_analyzer import AnalyzerEngine, Pattern, PatternRecognizer, RecognizerResult
from presidio_analyzer.nlp_engine import NlpEngineProvider
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig
from pydantic import BaseModel, Field

SUPPORTED_ENTITIES = [
    "PERSON",
    "EMAIL_ADDRESS",
    "IBAN_CODE",
    "PHONE_NUMBER",
    "CREDIT_CARD",
    "IP_ADDRESS",
]


class RedactedFinding(BaseModel):
    """Metadata for a single masked PII span (raw text is intentionally omitted)."""

    entity_type: str
    start: int
    end: int
    score: float


class RedactionResult(BaseModel):
    """Output of Presidio PII detection and anonymization."""

    redacted_text: str
    entities_redacted: int
    entity_counts: dict[str, int] = Field(default_factory=dict)
    findings: list[RedactedFinding] = Field(default_factory=list)


def _build_german_phone_recognizer() -> PatternRecognizer:
    """Create a deterministic recognizer for German & DACH phone formats."""
    patterns = [
        Pattern(
            name="de_intl_phone",
            regex=r"(?:\+49|0049)[\s\-/]?(?:\(0\)\s?)?\d{2,5}[\s\-/]?\d{3,10}(?:[\s\-/]?\d{1,6})?",
            score=0.85,
        ),
        Pattern(
            name="de_national_phone",
            regex=r"\b0\d{2,4}[\s\-/]\d{4,9}\b",
            score=0.75,
        ),
    ]
    return PatternRecognizer(
        supported_entity="PHONE_NUMBER",
        name="GermanPhoneRecognizer",
        supported_language="de",
        patterns=patterns,
    )


def _build_iban_recognizer() -> PatternRecognizer:
    """Create an explicit IBAN recognizer supporting spaced and compact DACH IBANs."""
    patterns = [
        Pattern(
            name="dach_iban",
            regex=r"\b(?:DE|AT|CH)\d{2}(?:\s?[A-Z0-9]{4}){3,6}(?:\s?[A-Z0-9]{1,4})?\b",
            score=0.95,
        ),
    ]
    return PatternRecognizer(
        supported_entity="IBAN_CODE",
        name="DachIbanRecognizer",
        supported_language="de",
        patterns=patterns,
    )


def _build_german_person_context_recognizer() -> PatternRecognizer:
    """Supplement NER for German honorific/labeled person names."""
    patterns = [
        Pattern(
            name="de_labeled_person",
            regex=r"(?<=Herr\s)[A-ZÄÖÜ][a-zäöüß]+(?:\s+[A-ZÄÖÜ][a-zäöüß]+)+|"
            r"(?<=Frau\s)[A-ZÄÖÜ][a-zäöüß]+(?:\s+[A-ZÄÖÜ][a-zäöüß]+)+",
            score=0.85,
        ),
    ]
    return PatternRecognizer(
        supported_entity="PERSON",
        name="GermanHonorificPersonRecognizer",
        supported_language="de",
        patterns=patterns,
    )


class PIIRedactor:
    """Detects and anonymizes German/English PII using Microsoft Presidio."""

    def __init__(self, score_threshold: float = 0.45) -> None:
        self.score_threshold = score_threshold
        self._analyzer = self._create_analyzer()
        self._anonymizer = AnonymizerEngine()  # type: ignore[no-untyped-call]

    @staticmethod
    def _create_analyzer() -> AnalyzerEngine:
        nlp_configuration: dict[str, Any] = {
            "nlp_engine_name": "spacy",
            "models": [
                {"lang_code": "en", "model_name": "en_core_web_sm"},
                {"lang_code": "de", "model_name": "de_core_news_sm"},
            ],
        }
        try:
            provider = NlpEngineProvider(nlp_configuration=nlp_configuration)
            nlp_engine = provider.create_engine()
            analyzer = AnalyzerEngine(
                nlp_engine=nlp_engine,
                supported_languages=["en", "de"],
            )
        except OSError:
            # Fallback to default English NLP engine if German spaCy model is absent
            analyzer = AnalyzerEngine(supported_languages=["en", "de"])

        for lang in ("de", "en"):
            de_phone = _build_german_phone_recognizer()
            de_phone.supported_language = lang
            analyzer.registry.add_recognizer(de_phone)

            dach_iban = _build_iban_recognizer()
            dach_iban.supported_language = lang
            analyzer.registry.add_recognizer(dach_iban)

            if lang == "de":
                analyzer.registry.add_recognizer(_build_german_person_context_recognizer())

        return analyzer

    def _analyze_with_language(self, text: str, language: str) -> list[RecognizerResult]:
        return self._analyzer.analyze(
            text=text,
            entities=SUPPORTED_ENTITIES,
            language=language,
            score_threshold=self.score_threshold,
        )

    def redact(self, text: str, language: str = "auto") -> RedactionResult:
        """Scan text for PII and replace sensitive spans with deterministic masks."""
        if not text.strip():
            return RedactionResult(redacted_text=text, entities_redacted=0)

        languages = ["de", "en"] if language == "auto" else [language]
        combined_results: list[RecognizerResult] = []
        for lang in languages:
            combined_results.extend(self._analyze_with_language(text, lang))

        # Deduplicate overlapping spans from multi-language pass by keeping highest score
        deduped = self._deduplicate_results(combined_results)
        if not deduped:
            return RedactionResult(redacted_text=text, entities_redacted=0)

        operators = {
            entity: OperatorConfig("replace", {"new_value": f"<{entity}>"})
            for entity in SUPPORTED_ENTITIES
        }
        anonymized = self._anonymizer.anonymize(
            text=text,
            analyzer_results=deduped,  # type: ignore[arg-type]
            operators=operators,
        )

        # Normalize any accidental raw IBAN/email remnants with strict regex guard
        redacted_text = self._defense_in_depth_mask(anonymized.text)

        counts = Counter(res.entity_type for res in deduped)
        findings = [
            RedactedFinding(
                entity_type=res.entity_type,
                start=res.start,
                end=res.end,
                score=round(float(res.score), 3),
            )
            for res in sorted(deduped, key=lambda r: r.start)
        ]

        return RedactionResult(
            redacted_text=redacted_text,
            entities_redacted=len(deduped),
            entity_counts=dict(counts),
            findings=findings,
        )

    @staticmethod
    def _deduplicate_results(results: list[RecognizerResult]) -> list[RecognizerResult]:
        """Keep non-overlapping highest-confidence spans."""
        ordered = sorted(
            results,
            key=lambda r: (-(r.score), -(r.end - r.start), r.start),
        )
        accepted: list[RecognizerResult] = []
        for candidate in ordered:
            overlaps = any(
                not (candidate.end <= existing.start or candidate.start >= existing.end)
                for existing in accepted
            )
            if not overlaps:
                accepted.append(candidate)
        return sorted(accepted, key=lambda r: r.start)

    @staticmethod
    def _defense_in_depth_mask(text: str) -> str:
        """Secondary deterministic guard ensuring no raw email or DACH IBAN survives."""
        text = re.sub(
            r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
            "<EMAIL_ADDRESS>",
            text,
        )
        text = re.sub(
            r"\b(?:DE|AT|CH)\d{2}(?:\s?[A-Z0-9]{4}){3,6}(?:\s?[A-Z0-9]{1,4})?\b",
            "<IBAN_CODE>",
            text,
        )
        return text


_default_redactor: PIIRedactor | None = None


def get_pii_redactor() -> PIIRedactor:
    """Return process-wide cached PIIRedactor instance."""
    global _default_redactor
    if _default_redactor is None:
        _default_redactor = PIIRedactor()
    return _default_redactor
