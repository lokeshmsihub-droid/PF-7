"""
Placeholder, Model Identifier, and Dummy Credential Detector.
Identifies mock credentials, sample keys, model strings, and repeating sequences.
"""
from typing import Set

KNOWN_PLACEHOLDERS: Set[str] = {
    "akiaiosfodnn7example",
    "wjalrxutnfemi/k7mdeng/bpxrficyexamplekey",
    "your-api-key",
    "yourapikey",
    "your_api_key",
    "your-key",
    "yourkey",
    "placeholder",
    "dummy",
    "fake",
    "example",
    "sample",
    "1234567890",
    "00000000",
    "xxxxxx",
    "aaaaaa",
    "test_key",
    "test-key",
    "testkey",
    "valid-key",
    "valid_key",
    "validkey",
    "mock-key",
    "mock_key",
    "mockkey",
    "fake-key",
    "fake_key",
    "sample-key",
    "sample_key",
    "temp-key",
    "secret123",
    "mysecret",
    "changeme",
    "change_me",
    "replace_me",
    "replace-me",
    "todo_secret",
}

KNOWN_MODEL_PREFIXES = (
    "llama-", "llama_", "gpt-", "gpt_", "claude-", "gemini-", "mistral-", "mixtral-",
    "deepseek-", "qwen-", "whisper-", "dall-e-", "bge-", "text-embedding-",
    "embed-", "stable-diffusion-", "bert-", "roberta-", "t5-", "falcon-",
    "gemma-", "phi-", "command-r", "cohere-", "sentence-transformers"
)

KNOWN_MODEL_SUFFIXES = (
    "-versatile", "-instruct", "-turbo", "-preview", "-vision", "-chat",
    "-latest", "-distill", "-quantized", "-gguf", "-fp16", "-int4", "-int8"
)


class PlaceholderDetector:
    @staticmethod
    def is_model_identifier(val: str) -> bool:
        """Check if value is a known AI/LLM model identifier rather than a credential."""
        s = val.lower().strip("\"' \t\r\n")
        if any(s.startswith(p) for p in KNOWN_MODEL_PREFIXES):
            return True
        if any(s.endswith(suf) for suf in KNOWN_MODEL_SUFFIXES):
            return True
        return False

    @staticmethod
    def is_sequential_or_repeated_pattern(val: str) -> bool:
        """Detect synthetic values made of repeated chunks like 0123456789abcdef repeated."""
        clean = val.strip("\"' \t\r\n")
        if len(clean) >= 16:
            for chunk_len in (4, 8, 16, 32):
                if len(clean) % chunk_len == 0 and len(clean) >= chunk_len * 2:
                    chunk = clean[:chunk_len]
                    if chunk * (len(clean) // chunk_len) == clean:
                        return True
            if "0123456789abcdef" in clean.lower():
                return True
        return False

    @classmethod
    def is_placeholder(cls, secret_val: str) -> bool:
        """Return True if secret matches known test placeholders, model IDs, or sequential patterns."""
        s_lower = secret_val.lower().strip("\"' \t\r\n")

        # 1. Model identifier (e.g. llama-3.3-70b-versatile)
        if cls.is_model_identifier(s_lower):
            return True

        # 2. Exact or substring match of known mock tokens (e.g. valid-key-123)
        if any(p in s_lower for p in KNOWN_PLACEHOLDERS):
            return True

        # 3. Variable template expressions like ${API_KEY} or <YOUR_KEY>
        if (s_lower.startswith("${") and s_lower.endswith("}")) or (s_lower.startswith("<") and s_lower.endswith(">")):
            return True

        # 4. Repeated sequential pattern (e.g. 0123456789abcdef0123456789abcdef...)
        if cls.is_sequential_or_repeated_pattern(s_lower):
            return True

        # 5. Low character diversity (e.g. 11111111 or AAAAAAAA)
        if len(secret_val) > 8 and len(set(secret_val)) <= 2:
            return True

        return False
