"""The local AI. Runs a free model on the firm's own PC through Ollama (https://ollama.com).

There is deliberately no cloud AI here: client data is never sent to the internet.
Every answer is forced into a JSON schema and validated, so the rest of the code gets clean data.
"""
from __future__ import annotations

import base64
import io
from typing import Any, Protocol, TypeVar

import httpx
from pydantic import BaseModel

from caoffice.core.config import is_local_url, settings

T = TypeVar("T", bound=BaseModel)


class LLM(Protocol):
    def extract(self, schema: type[T], system: str, content: list[dict[str, Any]],
                effort: str = "medium") -> T: ...


def pdf_block(pdf_bytes: bytes) -> dict[str, Any]:
    return {"type": "document", "source": {"type": "base64", "media_type": "application/pdf",
                                           "data": base64.standard_b64encode(pdf_bytes).decode("ascii")}}


def image_block(img_bytes: bytes, media_type: str) -> dict[str, Any]:
    return {"type": "image", "source": {"type": "base64", "media_type": media_type,
                                        "data": base64.standard_b64encode(img_bytes).decode("ascii")}}


def text_block(text: str) -> dict[str, Any]:
    return {"type": "text", "text": text}


class NotOfflineError(RuntimeError):
    pass


class LocalLLM:
    """Ollama on this PC or the office network. Refuses any internet address."""

    pages_per_call = 2      # small local models do better on short inputs
    batch_size = 20

    def __init__(self, url: str | None = None, model: str | None = None, vision_model: str | None = None,
                 timeout: float = 600.0):
        self.url = (url or settings.ollama_url).rstrip("/")
        if not is_local_url(self.url):
            raise NotOfflineError(f"OLLAMA_URL {self.url} is not on this PC or the office network. "
                                  "Client data must not leave the office.")
        self.model = model or settings.ollama_model
        self.vision_model = vision_model or settings.ollama_vision_model
        self.http = httpx.Client(timeout=timeout, trust_env=False)   # never route via a proxy

    @staticmethod
    def _pdf_to_text_or_images(pdf_bytes: bytes) -> tuple[str, list[str]]:
        from pypdf import PdfReader

        reader = PdfReader(io.BytesIO(pdf_bytes))
        pages = [(p.extract_text() or "") for p in reader.pages]
        if sum(len(t.strip()) for t in pages) >= 80 * len(pages):
            return "\n\n".join(f"--- Page {i + 1} ---\n{t}" for i, t in enumerate(pages)), []
        import pypdfium2 as pdfium   # scanned statement: render pages for the vision model

        images = []
        for page in pdfium.PdfDocument(pdf_bytes):
            buf = io.BytesIO()
            page.render(scale=2).to_pil().save(buf, format="PNG")
            images.append(base64.standard_b64encode(buf.getvalue()).decode("ascii"))
        return "", images

    def extract(self, schema: type[T], system: str, content: list[dict[str, Any]],
                effort: str = "medium") -> T:
        texts: list[str] = []
        images: list[str] = []
        for block in content:
            kind = block.get("type")
            if kind == "text":
                texts.append(block["text"])
            elif kind == "image":
                images.append(block["source"]["data"])
            elif kind == "document":
                pdf_text, pdf_images = self._pdf_to_text_or_images(base64.standard_b64decode(block["source"]["data"]))
                if pdf_text:
                    texts.insert(0, "Statement text (copied from the PDF):\n" + pdf_text)
                images.extend(pdf_images)
        model = self.vision_model if images else self.model
        user_msg: dict[str, Any] = {"role": "user", "content": "\n\n".join(texts)}
        if images:
            user_msg["images"] = images
        body = {
            "model": model,
            "messages": [{"role": "system", "content": system + "\nAnswer only with JSON matching the schema."},
                         user_msg],
            "format": schema.model_json_schema(),
            "stream": False,
            "options": {"temperature": 0, "num_ctx": 16384},
        }
        last_error: Exception | None = None
        for _ in range(2):  # one retry if the model returns malformed JSON
            try:
                resp = self.http.post(f"{self.url}/api/chat", json=body)
            except Exception as exc:
                raise RuntimeError(f"Cannot reach the local AI at {self.url}. Is Ollama running? ({exc})") from exc
            if resp.status_code == 404:
                raise RuntimeError(f"Model '{model}' is not installed. Run:  ollama pull {model}")
            if resp.status_code != 200:
                raise RuntimeError(f"Local AI error {resp.status_code}: {resp.text[:300]}")
            raw = resp.json().get("message", {}).get("content", "")
            try:
                return schema.model_validate_json(raw)
            except Exception as exc:
                last_error = exc
        raise RuntimeError(f"The local AI did not return valid data: {last_error}")


def get_llm() -> LLM:
    return LocalLLM()
