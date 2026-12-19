"""Pluggable pure-local CPU ONNX embedder (0 GPU VRAM, 0 network calls).

Supports:
  - `qwen3`: Qwen3-Embedding-0.6B INT8/Q4 ONNX (causal decoder, EOS + last-token pooling,
             query-side instruction prefix, MRL dimension truncation).
  - `bge`:   BAAI/bge-base-zh-v1.5 / bge-small-zh-v1.5 ONNX (BERT encoder, CLS pooling,
             optional Chinese retrieval query prefix — ready for lightweight/mobile targets).
"""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any, TYPE_CHECKING

if TYPE_CHECKING:
    import numpy as np

DEFAULT_QWEN3_INSTRUCT = "根据当前对话情境检索最相关的角色长期记忆"
DEFAULT_BGE_QUERY_PREFIX = "为这个句子生成表示以用于检索相关文章："


class LocalEmbedderError(RuntimeError):
    """Raised when local ONNX embedding cannot be initialized or executed."""


class LocalOnnxEmbedder:
    """Thread-safe, lazily loaded CPU-only ONNX text embedder."""

    def __init__(
        self,
        *,
        provider: str,
        model_dir: Path,
        model_id: str,
        model_filename: str = "model_int8.onnx",
        dimensions: int | None = None,
        max_length: int = 512,
        query_instruction: str = DEFAULT_QWEN3_INSTRUCT,
    ) -> None:
        if provider not in ("qwen3", "bge"):
            raise ValueError(f"Unsupported local ONNX provider: {provider!r}")
        self.provider = provider
        self.model_dir = Path(model_dir).resolve()
        self.model_id = model_id
        self.model_filename = model_filename
        self.dimensions = dimensions
        self.max_length = max_length
        self.query_instruction = query_instruction

        self._lock = threading.Lock()
        self._session: Any = None
        self._tokenizer: Any = None
        self._config: dict[str, Any] = {}
        self._input_names: set[str] = set()
        self._primary_output_name: str = ""
        self._kv_inputs: list[str] = []
        self._eos_id: int = 151643
        self._pad_id: int = 151643

    @property
    def onnx_path(self) -> Path:
        return self.model_dir / self.model_filename

    @property
    def tokenizer_path(self) -> Path:
        return self.model_dir / "tokenizer.json"

    @property
    def is_available(self) -> bool:
        return self.onnx_path.is_file() and self.tokenizer_path.is_file()

    @property
    def is_loaded(self) -> bool:
        return self._session is not None

    @property
    def model_fingerprint(self) -> str:
        """Fast stat-based fingerprint of the ONNX weights file for vector-cache validation."""
        try:
            st = self.onnx_path.stat()
            return f"{self.provider}:{self.model_filename}:{st.st_size}:{int(st.st_mtime_ns)}"
        except OSError:
            return f"{self.provider}:{self.model_filename}:missing"

    def unload(self) -> None:
        with self._lock:
            self._session = None
            self._tokenizer = None

    def _ensure_loaded(self) -> None:
        if self._session is not None:
            return
        with self._lock:
            if self._session is not None:
                return
            if not self.onnx_path.is_file():
                raise LocalEmbedderError(f"ONNX model file not found: {self.onnx_path}")
            if not self.tokenizer_path.is_file():
                raise LocalEmbedderError(f"Tokenizer file not found: {self.tokenizer_path}")

            import onnxruntime as ort
            from tokenizers import Tokenizer

            opts = ort.SessionOptions()
            opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
            # Always strictly CPUExecutionProvider to preserve GPU VRAM (e.g. ComfyUI).
            sess = ort.InferenceSession(
                str(self.onnx_path),
                sess_options=opts,
                providers=["CPUExecutionProvider"],
            )
            tok = Tokenizer.from_file(str(self.tokenizer_path))
            # HuggingFace tokenizers >= 1.0 separates config (`Tokenizer`) from execution (`CompiledTokenizer`).
            if hasattr(tok, "compile") and not hasattr(tok, "encode"):
                tok = tok.compile()

            cfg_path = self.model_dir / "config.json"
            cfg = json.loads(cfg_path.read_text(encoding="utf-8")) if cfg_path.is_file() else {}

            raw_eos = cfg.get("eos_token_id", 151643)
            eos_id = int(raw_eos[0]) if isinstance(raw_eos, list) and raw_eos else int(raw_eos)
            raw_pad = cfg.get("pad_token_id")
            pad_id = int(raw_pad) if raw_pad is not None else eos_id

            inputs = sess.get_inputs()
            outputs = sess.get_outputs()
            if not outputs:
                raise LocalEmbedderError(f"ONNX model has no outputs: {self.onnx_path}")

            self._config = cfg
            self._input_names = {i.name for i in inputs}
            self._kv_inputs = [i.name for i in inputs if i.name.startswith("past_key_values")]
            self._primary_output_name = outputs[0].name
            self._eos_id = eos_id
            self._pad_id = pad_id
            self._tokenizer = tok
            self._session = sess

    def _prep_texts(self, texts: list[str], *, is_query: bool) -> list[str]:
        if not is_query:
            return [str(t) for t in texts]
        if self.provider == "qwen3":
            prefix = f"Instruct: {self.query_instruction}\nQuery: " if self.query_instruction else ""
            return [f"{prefix}{t}" for t in texts]
        prefix = self.query_instruction or DEFAULT_BGE_QUERY_PREFIX
        return [f"{prefix}{t}" for t in texts]

    def _run_qwen3(self, texts: list[str]) -> "np.ndarray":
        import numpy as np

        encs = [self._tokenizer.encode(t) for t in texts]
        seqs: list[list[int]] = []
        limit = max(2, self.max_length - 1)
        for enc in encs:
            ids = list(enc.ids[:limit])
            if not ids or ids[-1] != self._eos_id:
                ids.append(self._eos_id)
            seqs.append(ids)

        batch_size = len(seqs)
        max_len = max(len(s) for s in seqs)
        input_ids = np.full((batch_size, max_len), self._pad_id, dtype=np.int64)
        attn_mask = np.zeros((batch_size, max_len), dtype=np.int64)
        last_pos: list[int] = []
        for idx, seq in enumerate(seqs):
            n = len(seq)
            input_ids[idx, :n] = seq
            attn_mask[idx, :n] = 1
            last_pos.append(n - 1)

        feed: dict[str, np.ndarray] = {
            "input_ids": input_ids,
            "attention_mask": attn_mask,
        }
        if "position_ids" in self._input_names:
            feed["position_ids"] = np.broadcast_to(
                np.arange(max_len, dtype=np.int64), (batch_size, max_len)
            ).copy()
        if self._kv_inputs:
            num_kv = int(self._config.get("num_key_value_heads", 8))
            head_dim = int(self._config.get("head_dim", 128))
            empty_kv = np.zeros((batch_size, num_kv, 0, head_dim), dtype=np.float32)
            for name in self._kv_inputs:
                feed[name] = empty_kv

        # Only fetch the primary hidden-state output; skip all present.*.key/value outputs.
        out = self._session.run([self._primary_output_name], feed)[0]
        if out.ndim == 3:
            vecs = np.stack([out[i, last_pos[i], :] for i in range(batch_size)], axis=0)
        elif out.ndim == 2:
            vecs = out
        else:
            raise LocalEmbedderError(f"Unexpected Qwen3 ONNX output shape: {out.shape}")
        return vecs.astype(np.float32, copy=False)

    def _run_bge(self, texts: list[str]) -> "np.ndarray":
        import numpy as np

        encs = [self._tokenizer.encode(t) for t in texts]
        seqs = [list(enc.ids[: self.max_length]) for enc in encs]
        batch_size = len(seqs)
        max_len = max(max(len(s) for s in seqs), 1)
        pad_id = int(self._config.get("pad_token_id", 0) or 0)

        input_ids = np.full((batch_size, max_len), pad_id, dtype=np.int64)
        attn_mask = np.zeros((batch_size, max_len), dtype=np.int64)
        for idx, seq in enumerate(seqs):
            n = len(seq)
            input_ids[idx, :n] = seq
            attn_mask[idx, :n] = 1

        feed: dict[str, np.ndarray] = {
            "input_ids": input_ids,
            "attention_mask": attn_mask,
        }
        if "token_type_ids" in self._input_names:
            feed["token_type_ids"] = np.zeros((batch_size, max_len), dtype=np.int64)

        out = self._session.run([self._primary_output_name], feed)[0]
        if out.ndim == 3:
            vecs = out[:, 0, :]
        elif out.ndim == 2:
            vecs = out
        else:
            raise LocalEmbedderError(f"Unexpected BGE ONNX output shape: {out.shape}")
        return vecs.astype(np.float32, copy=False)

    def embed(self, texts: list[str], *, is_query: bool = False) -> list[list[float]]:
        if not texts:
            return []
        import numpy as np

        self._ensure_loaded()
        prepped = self._prep_texts(texts, is_query=is_query)
        with self._lock:
            if self.provider == "qwen3":
                vecs = self._run_qwen3(prepped)
            else:
                vecs = self._run_bge(prepped)

        if self.dimensions is not None:
            if vecs.shape[1] < self.dimensions:
                raise LocalEmbedderError(
                    f"Model output dim {vecs.shape[1]} < configured dimensions {self.dimensions}"
                )
            if vecs.shape[1] > self.dimensions:
                vecs = vecs[:, : self.dimensions]

        norms = np.linalg.norm(vecs, axis=1, keepdims=True)
        normed = vecs / np.clip(norms, 1e-12, None)
        return normed.tolist()

    def try_embed(
        self,
        texts: list[str],
        *,
        is_query: bool = False,
        timeout_s: float = 0.06,
        allow_cold_load: bool = False,
    ) -> list[list[float]] | None:
        """Best-effort bounded-wait embedding for latency-budgeted paths (`peek_related`).

        Returns `None` immediately when:
          - the ONNX session is not yet loaded and `allow_cold_load` is False (avoids 2-3s cold load in hooks);
          - the inference lock cannot be acquired within `timeout_s` (e.g. concurrent batch reindex).
        """
        if not texts:
            return []
        if not allow_cold_load and self._session is None:
            return None
        if allow_cold_load and self._session is None:
            self._ensure_loaded()

        acquired = self._lock.acquire(timeout=max(0.005, float(timeout_s)))
        if not acquired:
            return None
        try:
            if self._session is None:
                return None
            import numpy as np

            prepped = self._prep_texts(texts, is_query=is_query)
            if self.provider == "qwen3":
                vecs = self._run_qwen3(prepped)
            else:
                vecs = self._run_bge(prepped)
        finally:
            self._lock.release()

        if self.dimensions is not None:
            if vecs.shape[1] < self.dimensions:
                raise LocalEmbedderError(
                    f"Model output dim {vecs.shape[1]} < configured dimensions {self.dimensions}"
                )
            if vecs.shape[1] > self.dimensions:
                vecs = vecs[:, : self.dimensions]

        norms = np.linalg.norm(vecs, axis=1, keepdims=True)
        normed = vecs / np.clip(norms, 1e-12, None)
        return normed.tolist()
