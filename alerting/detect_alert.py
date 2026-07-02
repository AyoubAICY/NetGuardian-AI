import os
from functools import lru_cache
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent
DEFAULT_MODEL_NAME = "bert-base-uncased"
DEFAULT_ADAPTER_DIR = BASE_DIR / "models"
DEFAULT_NUM_LABELS = int(os.getenv("ALERTING_NUM_LABELS", "8834"))
DEFAULT_MAX_LENGTH = int(os.getenv("ALERTING_MAX_LENGTH", "512"))


def _build_quantization_config(torch):
    try:
        from transformers import BitsAndBytesConfig
    except ImportError:
        return None

    if not torch.cuda.is_available():
        return None

    return BitsAndBytesConfig(
        load_in_4bit=True,
        bnb_4bit_quant_type="nf4",
        bnb_4bit_compute_dtype=torch.float16,
        offload_buffers=True,
    )


def _resolve_adapter_dir(adapter_dir=None):
    if adapter_dir is None:
        return DEFAULT_ADAPTER_DIR

    path = Path(adapter_dir)
    if path.is_absolute():
        return path
    return BASE_DIR / path


@lru_cache(maxsize=1)
def load_model(
    model_name=DEFAULT_MODEL_NAME,
    adapter_dir=None,
    num_labels=DEFAULT_NUM_LABELS,
):
    import torch
    from peft import PeftModel
    from transformers import AutoModelForSequenceClassification, AutoTokenizer

    adapter_path = _resolve_adapter_dir(adapter_dir)
    tokenizer = AutoTokenizer.from_pretrained(model_name)
    quantization_config = _build_quantization_config(torch)

    model_kwargs = {"num_labels": int(num_labels)}
    if quantization_config is not None:
        model_kwargs["quantization_config"] = quantization_config
        model_kwargs["device_map"] = "auto"

    base_model = AutoModelForSequenceClassification.from_pretrained(
        model_name,
        **model_kwargs,
    )

    if adapter_path.exists() and (adapter_path / "adapter_config.json").exists():
        model = PeftModel.from_pretrained(base_model, adapter_path, is_trainable=False)
    else:
        model = base_model

    if quantization_config is None and torch.cuda.is_available():
        model = model.to("cuda")

    model.eval()
    return tokenizer, model


def predict(model, tokenizer, text, max_length=DEFAULT_MAX_LENGTH):
    import torch

    device = next(model.parameters()).device
    encoded = tokenizer(
        text,
        return_tensors="pt",
        truncation=True,
        padding="max_length",
        max_length=max_length,
    )
    encoded = {key: value.to(device) for key, value in encoded.items()}

    with torch.no_grad():
        outputs = model(**encoded)

    probabilities = torch.nn.functional.softmax(outputs.logits, dim=-1)
    predicted_index = torch.argmax(probabilities, dim=-1).item()
    confidence = probabilities[0][predicted_index].item()
    return predicted_index, confidence
